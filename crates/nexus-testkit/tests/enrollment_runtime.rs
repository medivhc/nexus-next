//! 双后端（sim / real）运行时集成测试：覆盖设备审批入网与官方兼容/自建发现服务闭环。
// covers: R122, R123, R274

use nexus_core_proto::enrollment::{
    EnrollmentAuditAction, EnrollmentDecision, EnrollmentDecisionKind, EnrollmentQueue,
    EnrollmentRequest, EnrollmentStatus, GrantId, MembershipGrant, RequestId,
    DEFAULT_GRANT_TTL_MS,
};
use nexus_core_proto::roster::{Device, DeviceRole, Roster};
use nexus_core_proto::{NodeId, SecretKey, Timestamp};
use nexus_fabric_iroh::{discovery, Config as IrohConfig, IrohTransport};
use nexus_fabric_sim::{sim_discovery_reset, sim_discovery_set_deliver_delay_ms, sim_discovery_set_offline, SimTransport};
use nexus_runtime::{ctl_session, load_or_create_device_key, CtlCall, Node};
use nexus_sys_real::RealSystem;
use nexus_sys_sim::{SimClock, SimDisk, SimSystem};
use nexus_wire::{AgentCredential, CtlRequest, CtlResponse, ErrorCode};
use std::rc::Rc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

async fn ctl(
    tx: &mpsc::Sender<CtlCall>,
    req: CtlRequest,
    agent: Option<AgentCredential>,
) -> CtlResponse {
    let (call, mut client) = ctl_session(req, agent);
    tx.send(call).await.expect("node channel open");
    client.rx.recv().await.expect("node replied")
}

#[test]
fn sim_full_enrollment_lifecycle_outage_expiry_revocation_migration_and_security() {
    sim_discovery_reset();
    let clock = SimClock::default();
    let admin_disk = SimDisk::default();
    let dev_a_disk = SimDisk::default();
    let dev_b_disk = SimDisk::default();
    let dev_rej_disk = SimDisk::default();
    let dev_exp_disk = SimDisk::default();
    let dev_grant_exp_disk = SimDisk::default();

    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(600))
        .build();

    let (admin_tx_out, mut admin_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (admin_stop_tx, admin_stop_rx) = mpsc::channel::<()>(2);
    let (dev_a_tx_out, mut dev_a_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (dev_a_stop_tx, dev_a_stop_rx) = mpsc::channel::<()>(2);
    let (dev_b_tx_out, mut dev_b_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(1);
    let (dev_rej_tx_out, mut dev_rej_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(1);
    let (dev_exp_tx_out, mut dev_exp_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(1);
    let (dev_gexp_tx_out, mut dev_gexp_rx_out) = mpsc::channel::<mpsc::Sender<CtlCall>>(1);

    let spawn_sim_node = |disk: SimDisk,
                          clock: SimClock,
                          host: &'static str,
                          name: &'static str,
                          seed: u64,
                          tx_out: mpsc::Sender<mpsc::Sender<CtlCall>>| async move {
        let sys = SimSystem::new(disk, seed, clock);
        let key = load_or_create_device_key(&sys).unwrap();
        let me = NodeId(key.public().0);
        let tr = SimTransport::bind(me, host).await.unwrap();
        let node = Rc::new(Node::new(tr, sys, name).unwrap());
        let (ctl_tx, mut ctl_rx) = mpsc::channel(32);
        let _ = tx_out.send(ctl_tx).await;
        let _ = node.run(&mut ctl_rx).await;
        Ok::<(), Box<dyn std::error::Error>>(())
    };

    for (host, disk, seed, tx_out, stop_rx) in [
        ("admin", admin_disk.clone(), 101, admin_tx_out, admin_stop_rx),
        ("dev-a", dev_a_disk.clone(), 202, dev_a_tx_out, dev_a_stop_rx),
    ] {
        let clk = clock.clone();
        let stop_rx = Rc::new(tokio::sync::Mutex::new(stop_rx));
        sim.host(host, move || {
            let disk = disk.clone();
            let clk = clk.clone();
            let tx_out = tx_out.clone();
            let stop_rx = stop_rx.clone();
            async move {
                for generation in 0..2u64 {
                    let sys = SimSystem::new(disk.clone(), seed + generation, clk.clone());
                    let key = load_or_create_device_key(&sys).unwrap();
                    let me = NodeId(key.public().0);
                    let tr = SimTransport::bind(me, host).await.unwrap();
                    let node = Rc::new(Node::new(tr, sys, host).unwrap());
                    let (ctl_tx, mut ctl_rx) = mpsc::channel(32);
                    let _ = tx_out.send(ctl_tx).await;
                    let mut guard = stop_rx.lock().await;
                    tokio::select! {
                        _ = node.run(&mut ctl_rx) => {}
                        _ = guard.recv() => {}
                    }
                }
                Ok::<(), Box<dyn std::error::Error>>(())
            }
        });
    }
    {
        let disk = dev_b_disk.clone();
        let clk = clock.clone();
        sim.host("dev-b", move || {
            spawn_sim_node(disk.clone(), clk.clone(), "dev-b", "dev-b", 303, dev_b_tx_out.clone())
        });
    }
    {
        let disk = dev_rej_disk.clone();
        let clk = clock.clone();
        sim.host("dev-rej", move || {
            spawn_sim_node(disk.clone(), clk.clone(), "dev-rej", "dev-rej", 404, dev_rej_tx_out.clone())
        });
    }
    {
        let disk = dev_exp_disk.clone();
        let clk = clock.clone();
        sim.host("dev-exp", move || {
            spawn_sim_node(disk.clone(), clk.clone(), "dev-exp", "dev-exp", 505, dev_exp_tx_out.clone())
        });
    }
    {
        let disk = dev_grant_exp_disk.clone();
        let clk = clock.clone();
        sim.host("dev-gexp", move || {
            spawn_sim_node(disk.clone(), clk.clone(), "dev-gexp", "dev-gexp", 606, dev_gexp_tx_out.clone())
        });
    }

    let clk = clock.clone();
    sim.client("driver", async move {
        let mut admin = admin_rx_out.recv().await.unwrap();
        let mut dev_a = dev_a_rx_out.recv().await.unwrap();
        let dev_b = dev_b_rx_out.recv().await.unwrap();
        let dev_rej = dev_rej_rx_out.recv().await.unwrap();
        let dev_exp = dev_exp_rx_out.recv().await.unwrap();
        let dev_gexp = dev_gexp_rx_out.recv().await.unwrap();

        // 1. Create network on admin.
        let init_rep = match ctl(&admin, CtlRequest::Init { name: Some("admin".into()) }, None).await {
            CtlResponse::Init(r) => r,
            other => panic!("expected Init, got {other:?}"),
        };
        let network_id_hex = NodeId(init_rep.root.0).to_string();

        // Official default is not deployed yet: status reports false.
        match ctl(&admin, CtlRequest::DiscoveryStatus, None).await {
            CtlResponse::DiscoveryConfig(cfg) => {
                assert!(!cfg.official_default_deployed);
                assert!(cfg.discovery_url.is_none());
            }
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        }

        // 2. Agent credential must be denied on ALL 9 enrollment/discovery control requests.
        let agent_cred = match ctl(
            &admin,
            CtlRequest::AgentIssue {
                label: "ci-bot".into(),
                grants: vec!["node.info@**".into()],
                ttl_ms: 3_600_000,
            },
            None,
        )
        .await
        {
            CtlResponse::AgentIssued(rep) => AgentCredential::decode(&rep.credential).unwrap(),
            other => panic!("expected AgentIssued, got {other:?}"),
        };
        let forbidden_for_agent = vec![
            CtlRequest::EnrollmentInvite { ttl_secs: None, discovery_url: Some("http://disc-a.sim".into()) },
            CtlRequest::EnrollmentRequest {
                invite: "nxi1-abc".into(),
                name: None,
                platform: None,
                discovery_url: None,
            },
            CtlRequest::EnrollmentStatus { request_id: None },
            CtlRequest::EnrollmentList,
            CtlRequest::EnrollmentApprove {
                request_id: "00112233445566778899aabbccddeeff".into(),
                name: None,
            },
            CtlRequest::EnrollmentApproveStart {
                request_id: "00112233445566778899aabbccddeeff".into(),
                name: None,
            },
            CtlRequest::EnrollmentApproveProgress { operation_id: "a".repeat(32) },
            CtlRequest::EnrollmentReject {
                request_id: "00112233445566778899aabbccddeeff".into(),
                reason: None,
            },
            CtlRequest::EnrollmentRevoke { device: "dev-a".into(), reason: None },
            CtlRequest::DiscoveryStatus,
            CtlRequest::DiscoveryMigrate { url: "http://disc-b.sim".into(), pinned_ca_sha256: None },
        ];
        for req in forbidden_for_agent {
            match ctl(&admin, req.clone(), Some(agent_cred.clone())).await {
                CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied, "req={req:?} err={e:?}"),
                other => panic!("agent must be denied for {req:?}, got {other:?}"),
            }
        }

        // 3. Issue invite using provider A.
        let invite_a = match ctl(
            &admin,
            CtlRequest::EnrollmentInvite {
                ttl_secs: Some(3600),
                discovery_url: Some("http://disc-a.sim".into()),
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentInvite(rep) => {
                assert!(rep.invite.starts_with("nxi1-"));
                assert_eq!(rep.network_id, network_id_hex);
                assert_eq!(rep.discovery_url.as_deref(), Some("http://disc-a.sim"));
                rep.invite
            }
            other => panic!("expected EnrollmentInvite, got {other:?}"),
        };

        // 4. dev-a submits request + duplicate request idempotency.
        let req_a_1 = match ctl(
            &dev_a,
            CtlRequest::EnrollmentRequest {
                invite: invite_a.clone(),
                name: Some("dev-a".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest, got {other:?}"),
        };
        assert!(!req_a_1.joined);
        assert_eq!(req_a_1.record.status, EnrollmentStatus::Pending);
        assert_eq!(req_a_1.record.challenge_sas.len(), 9);

        let req_a_2 = match ctl(
            &dev_a,
            CtlRequest::EnrollmentRequest {
                invite: invite_a.clone(),
                name: Some("dev-a".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected idempotent EnrollmentRequest, got {other:?}"),
        };
        assert_eq!(req_a_1.record.request_id, req_a_2.record.request_id);
        assert_eq!(req_a_1.record.challenge_sas, req_a_2.record.challenge_sas);

        // Admin polls list and sees exactly 1 pending record with matching SAS & fingerprint.
        let list = match ctl(&admin, CtlRequest::EnrollmentList, None).await {
            CtlResponse::EnrollmentList(l) => l,
            other => panic!("expected EnrollmentList, got {other:?}"),
        };
        assert_eq!(list.records.len(), 1);
        assert_eq!(list.records[0].request_id, req_a_1.record.request_id);
        assert_eq!(list.records[0].challenge_sas, req_a_1.record.challenge_sas);
        assert_eq!(list.records[0].fingerprint, req_a_1.record.fingerprint);
        assert_eq!(list.records[0].platform, "linux");
        assert!(list.sync_error.is_none());

        // Non-admin device cannot approve or list.
        match ctl(&dev_b, CtlRequest::EnrollmentList, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidState),
            other => panic!("non-admin EnrollmentList must fail, got {other:?}"),
        }

        // 5. R274：批准以操作快照异步推进（离线发现服务 + 投递延迟下仍能观察各阶段并断点轮询）。
        sim_discovery_set_offline("http://disc-a.sim", true);
        sim_discovery_set_deliver_delay_ms("http://disc-a.sim", 300);
        let operation_id = match ctl(
            &admin,
            CtlRequest::EnrollmentApproveStart {
                request_id: req_a_1.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentApproveStart { operation_id } => operation_id,
            other => panic!("expected EnrollmentApproveStart, got {other:?}"),
        };
        assert_eq!(operation_id.len(), 32);
        // 同一申请在批准中重复 start 复用同一操作，不会双写名册。
        match ctl(
            &admin,
            CtlRequest::EnrollmentApproveStart {
                request_id: req_a_1.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentApproveStart { operation_id: same } => assert_eq!(same, operation_id),
            other => panic!("expected reused EnrollmentApproveStart, got {other:?}"),
        }
        let mut seen_phases = Vec::new();
        let status = loop {
            let status = match ctl(
                &admin,
                CtlRequest::EnrollmentApproveProgress { operation_id: operation_id.clone() },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentApproveStatus(status) => status,
                other => panic!("expected EnrollmentApproveStatus, got {other:?}"),
            };
            if seen_phases.last().map(String::as_str) != Some(status.phase.as_str()) {
                seen_phases.push(status.phase.clone());
            }
            if status.phase == "connecting" {
                assert!(!status.done, "connecting snapshot must not be done");
                assert!(status.result.is_none() && status.error.is_none());
            }
            if status.done {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(status.operation_id, operation_id);
        assert_eq!(
            status.history.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["preparing", "writing_roster", "connecting", "broadcasting", "done"]
        );
        assert!(seen_phases.contains(&"connecting".to_string()), "seen={seen_phases:?}");
        let approve_a = status.result.expect("done status carries decision report");
        assert!(!approve_a.delivered);
        assert!(approve_a.delivery_error.is_some());
        assert_eq!(approve_a.record.status, EnrollmentStatus::Approved);
        assert_eq!(approve_a.roster_version, Some(2));
        assert!(status.error.is_none());
        // 不存在的操作与非法操作编号返回明确错误。
        match ctl(&admin, CtlRequest::EnrollmentApproveProgress { operation_id: "f".repeat(32) }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::NotFound),
            other => panic!("unknown operation must be NotFound, got {other:?}"),
        }
        match ctl(&admin, CtlRequest::EnrollmentApproveProgress { operation_id: "../bad".into() }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidInput),
            other => panic!("invalid operation id must be InvalidInput, got {other:?}"),
        }
        // 后台批准失败时同样落 done 快照：页面能通过 error 与成功结果区分。
        let failed_op = match ctl(
            &admin,
            CtlRequest::EnrollmentApproveStart { request_id: "0".repeat(32), name: None },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentApproveStart { operation_id } => operation_id,
            other => panic!("expected EnrollmentApproveStart for failing operation, got {other:?}"),
        };
        let failed_status = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = match ctl(
                    &admin,
                    CtlRequest::EnrollmentApproveProgress { operation_id: failed_op.clone() },
                    None,
                )
                .await
                {
                    CtlResponse::EnrollmentApproveStatus(status) => status,
                    other => panic!("expected EnrollmentApproveStatus, got {other:?}"),
                };
                if status.done {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("failed approval must still finish");
        assert_eq!(failed_status.phase, "done");
        assert_eq!(
            failed_status.history.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["preparing", "writing_roster", "done"]
        );
        assert!(failed_status.result.is_none());
        let failure = failed_status.error.expect("failed approval carries an explicit error");
        assert_eq!(failure.code, ErrorCode::NotFound);
        assert!(failure.message.contains("入网"), "message={}", failure.message);

        sim_discovery_set_deliver_delay_ms("http://disc-a.sim", 0);
        admin_stop_tx.send(()).await.unwrap();
        admin = admin_rx_out.recv().await.unwrap();
        sim_discovery_set_offline("http://disc-a.sim", false);
        clk.jump(Duration::from_secs(4));
        // 重启后操作表只在内存里，旧操作编号已不可查。
        match ctl(&admin, CtlRequest::EnrollmentApproveProgress { operation_id }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::NotFound),
            other => panic!("restart must drop approval operations, got {other:?}"),
        }

        // Re-approving same request must fail (replay / already decided).
        match ctl(
            &admin,
            CtlRequest::EnrollmentApprove {
                request_id: req_a_1.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await
        {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidState),
            other => panic!("re-approve must fail, got {other:?}"),
        }

        // Ordinary network operations start working without an enrollment_status call.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if matches!(
                    ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await,
                    CtlResponse::Status(s) if s.online
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .expect("applicant joins in the background");

        // Status reports the membership that the daemon already installed.
        let status_a = match ctl(&dev_a, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest status, got {other:?}"),
        };
        assert!(status_a.joined);
        assert_eq!(status_a.record.status, EnrollmentStatus::Approved);
        assert_eq!(status_a.roster_version, Some(2));

        // Verify real overlay connectivity both ways.
        match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("dev-a -> admin must be online, got {other:?}"),
        }
        match ctl(&admin, CtlRequest::RemoteStatus { node: "dev-a".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("admin -> dev-a must be online, got {other:?}"),
        }

        // Member (non-admin) still cannot approve/invite/migrate.
        match ctl(&dev_a, CtlRequest::EnrollmentInvite { ttl_secs: None, discovery_url: None }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidState),
            other => panic!("member cannot issue invites, got {other:?}"),
        }

        // 6. Restart dev-a -> reconnects with persisted grant without re-approval.
        dev_a_stop_tx.send(()).await.unwrap();
        dev_a = dev_a_rx_out.recv().await.unwrap();
        match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("restarted dev-a must reconnect without re-approval, got {other:?}"),
        }

        // 7. Discovery outage -> existing valid cached grant continues working.
        sim_discovery_set_offline("http://disc-a.sim", true);
        match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("dev-a must keep working during discovery outage, got {other:?}"),
        }
        match ctl(&admin, CtlRequest::EnrollmentList, None).await {
            CtlResponse::EnrollmentList(l) => assert!(l.sync_error.is_some()),
            other => panic!("expected EnrollmentList with sync_error, got {other:?}"),
        }
        sim_discovery_set_offline("http://disc-a.sim", false);

        // 8. Reject flow.
        let req_rej = match ctl(
            &dev_rej,
            CtlRequest::EnrollmentRequest {
                invite: invite_a.clone(),
                name: Some("dev-rej".into()),
                platform: Some("android".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest, got {other:?}"),
        };
        let _ = ctl(&admin, CtlRequest::EnrollmentList, None).await;
        sim_discovery_set_offline("http://disc-a.sim", true);
        let dec_rej = match ctl(
            &admin,
            CtlRequest::EnrollmentReject {
                request_id: req_rej.record.request_id.to_hex(),
                reason: Some("陌生设备".into()),
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentDecision(d) => d,
            other => panic!("expected reject decision, got {other:?}"),
        };
        assert!(!dec_rej.delivered);
        assert_eq!(dec_rej.record.status, EnrollmentStatus::Rejected);
        sim_discovery_set_offline("http://disc-a.sim", false);
        clk.jump(Duration::from_secs(4));

        let st_rej = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match ctl(&dev_rej, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
                    CtlResponse::EnrollmentRequest(r) if r.record.status == EnrollmentStatus::Rejected => break r,
                    CtlResponse::EnrollmentRequest(r) => assert_eq!(r.record.status, EnrollmentStatus::Pending),
                    other => panic!("expected pending or rejected status, got {other:?}"),
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }).await.expect("original rejection is delivered after recovery");
        assert!(!st_rej.joined);
        assert_eq!(st_rej.record.status, EnrollmentStatus::Rejected);
        assert_eq!(st_rej.record.reason.as_deref(), Some("陌生设备"));

        // 9. Request expiry flow.
        let req_exp = match ctl(
            &dev_exp,
            CtlRequest::EnrollmentRequest {
                invite: invite_a.clone(),
                name: Some("dev-exp".into()),
                platform: Some("windows".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest, got {other:?}"),
        };
        let _ = ctl(&admin, CtlRequest::EnrollmentList, None).await;
        clk.jump(Duration::from_secs(11 * 60));

        let st_exp = match ctl(&dev_exp, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected expired status, got {other:?}"),
        };
        assert!(!st_exp.joined);
        assert_eq!(st_exp.record.status, EnrollmentStatus::Expired);
        match ctl(
            &admin,
            CtlRequest::EnrollmentApprove {
                request_id: req_exp.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await
        {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::InvalidState),
            other => panic!("approving expired request must fail, got {other:?}"),
        }

        // 10. Discovery migration (provider A -> provider B): network_id & existing grants unchanged!
        let pin_on_http = ctl(
            &admin,
            CtlRequest::DiscoveryMigrate {
                url: "http://disc-b.sim".into(),
                pinned_ca_sha256: Some("ab".repeat(32)),
            },
            None,
        )
        .await;
        assert!(matches!(pin_on_http, CtlResponse::Error(e) if e.code == ErrorCode::InvalidInput));

        sim_discovery_set_offline("http://disc-b.sim", true);
        let failed = match ctl(
            &admin,
            CtlRequest::DiscoveryMigrate {
                url: "http://disc-b.sim".into(),
                pinned_ca_sha256: None,
            },
            None,
        )
        .await {
            CtlResponse::DiscoveryConfig(c) => c,
            other => panic!("expected failed migration report, got {other:?}"),
        };
        assert!(!failed.published);
        assert!(failed.publish_error.is_some());
        assert_eq!(failed.discovery_url.as_deref(), Some("http://disc-a.sim"));
        let active = match ctl(&admin, CtlRequest::DiscoveryStatus, None).await {
            CtlResponse::DiscoveryConfig(c) => c,
            other => panic!("expected active discovery configuration, got {other:?}"),
        };
        assert!(active.published);
        assert_eq!(active.revision, failed.revision);
        assert!(matches!(
            ctl(&admin, CtlRequest::EnrollmentInvite {
                ttl_secs: None,
                discovery_url: Some("http://disc-b.sim".into()),
            }, None).await,
            CtlResponse::Error(e) if e.code == ErrorCode::Unreachable
        ));
        sim_discovery_set_offline("http://disc-b.sim", false);

        let mig = match ctl(
            &admin,
            CtlRequest::DiscoveryMigrate {
                url: "http://disc-b.sim".into(),
                pinned_ca_sha256: None,
            },
            None,
        )
        .await
        {
            CtlResponse::DiscoveryConfig(c) => c,
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        };
        assert!(mig.published);
        assert_eq!(mig.discovery_url.as_deref(), Some("http://disc-b.sim"));
        assert!(mig.pinned_ca_sha256.is_none());
        assert_eq!(mig.peers_notified, 1);
        assert!(mig.peers_unreachable.is_empty());

        let old_invite_request = match ctl(
            &dev_exp,
            CtlRequest::EnrollmentRequest {
                invite: invite_a.clone(),
                name: None,
                platform: None,
                discovery_url: None,
            },
            None,
        ).await {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("an outstanding invite can still submit to the old provider: {other:?}"),
        };
        let list_after_migration = match ctl(&admin, CtlRequest::EnrollmentList, None).await {
            CtlResponse::EnrollmentList(list) => list,
            other => panic!("expected queue after migration: {other:?}"),
        };
        assert!(list_after_migration.records.iter().any(|record| {
            record.request_id == old_invite_request.record.request_id && record.status == EnrollmentStatus::Pending
        }));
        assert!(matches!(
            ctl(&admin, CtlRequest::EnrollmentReject {
                request_id: old_invite_request.record.request_id.to_hex(),
                reason: None,
            }, None).await,
            CtlResponse::EnrollmentDecision(report) if report.delivered
        ));

        // Kill provider A completely: dev-a keeps working, and new dev-b enrolls via provider B!
        sim_discovery_set_offline("http://disc-a.sim", true);
        match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("existing peer must keep working after migration, got {other:?}"),
        }

        let invite_b = match ctl(
            &admin,
            CtlRequest::EnrollmentInvite { ttl_secs: Some(3600), discovery_url: None },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentInvite(rep) => {
                assert_eq!(rep.network_id, network_id_hex, "migration must NOT change network_id");
                assert_eq!(rep.discovery_url.as_deref(), Some("http://disc-b.sim"));
                rep.invite
            }
            other => panic!("expected invite on provider B, got {other:?}"),
        };
        let req_b = match ctl(
            &dev_b,
            CtlRequest::EnrollmentRequest {
                invite: invite_b.clone(),
                name: Some("dev-b".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest for dev-b, got {other:?}"),
        };
        let dec_b = match ctl(
            &admin,
            CtlRequest::EnrollmentApprove {
                request_id: req_b.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentDecision(d) => d,
            other => panic!("expected approve for dev-b, got {other:?}"),
        };
        assert!(dec_b.delivered);
        let st_b = match ctl(&dev_b, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected dev-b joined, got {other:?}"),
        };
        assert!(st_b.joined);
        match ctl(&dev_b, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("dev-b must reach admin, got {other:?}"),
        }

        // 11. Revocation sync: existing CtlRequest::Revoke AND CtlRequest::EnrollmentRevoke both update queue + audit and fail-closed!
        match ctl(&admin, CtlRequest::Revoke { name: "dev-b".into() }, None).await {
            CtlResponse::Membership(m) => assert_eq!(m.name, "dev-b"),
            other => panic!("expected Revoke MembershipReport, got {other:?}"),
        }
        match ctl(&dev_b, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied),
            other => panic!("revoked dev-b must fail-closed, got {other:?}"),
        }

        match ctl(
            &admin,
            CtlRequest::EnrollmentRevoke { device: "dev-a".into(), reason: Some("设备退役".into()) },
            None,
        )
        .await
        {
            CtlResponse::Membership(m) => assert_eq!(m.name, "dev-a"),
            other => panic!("expected EnrollmentRevoke MembershipReport, got {other:?}"),
        }
        match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied),
            other => panic!("revoked dev-a must fail-closed, got {other:?}"),
        }

        let final_list = match ctl(&admin, CtlRequest::EnrollmentList, None).await {
            CtlResponse::EnrollmentList(l) => l,
            other => panic!("expected EnrollmentList, got {other:?}"),
        };
        let statuses: Vec<EnrollmentStatus> = final_list.records.iter().map(|r| r.status).collect();
        assert!(statuses.contains(&EnrollmentStatus::Revoked));
        assert!(statuses.contains(&EnrollmentStatus::Rejected));
        assert!(statuses.contains(&EnrollmentStatus::Expired));
        assert!(final_list
            .audit
            .iter()
            .any(|a| a.action == EnrollmentAuditAction::ProviderMigrated));
        assert!(final_list
            .audit
            .iter()
            .any(|a| a.action == EnrollmentAuditAction::Revoked && a.detail.contains("设备退役")));

        // 12. Cached MembershipGrant expiry MUST fail-closed even when discovery is offline!
        let req_gexp = match ctl(
            &dev_gexp,
            CtlRequest::EnrollmentRequest {
                invite: invite_b,
                name: Some("dev-gexp".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected EnrollmentRequest, got {other:?}"),
        };
        let _ = ctl(
            &admin,
            CtlRequest::EnrollmentApprove {
                request_id: req_gexp.record.request_id.to_hex(),
                name: None,
            },
            None,
        )
        .await;
        let st_gexp = match ctl(&dev_gexp, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
            CtlResponse::EnrollmentRequest(r) => r,
            other => panic!("expected joined, got {other:?}"),
        };
        assert!(st_gexp.joined);
        match ctl(&dev_gexp, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Status(s) => assert!(s.online),
            other => panic!("dev-gexp must be online before expiry, got {other:?}"),
        }

        // Discovery offline + jump 31 days past 30-day grant TTL -> fail-closed BOTH outgoing & incoming!
        sim_discovery_set_offline("http://disc-b.sim", true);
        clk.jump(Duration::from_millis(DEFAULT_GRANT_TTL_MS + 60_000));
        match ctl(&dev_gexp, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied, "expired grant outgoing must fail-closed: {e:?}"),
            other => panic!("expired grant outgoing must fail-closed, got {other:?}"),
        }
        match ctl(&admin, CtlRequest::RemoteStatus { node: "dev-gexp".into() }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied, "expired grant incoming must fail-closed: {e:?}"),
            other => panic!("expired grant incoming must fail-closed, got {other:?}"),
        }
        match ctl(&dev_gexp, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
            CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied),
            other => panic!("expired grant status must fail-closed, got {other:?}"),
        }

        Ok(())
    });

    sim.run().expect("sim enrollment runtime scenario passed");
}

#[tokio::test]
async fn real_iroh_enrollment_hosted_self_hosted_migration_outage_and_security() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            // Start two real HTTP discovery servers: provider 1 (Hosted mode) & provider 2 (SelfHosted mode).
            let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url_a = format!("http://{}", listener_a.local_addr().unwrap());
            let srv_a = tokio::spawn(discovery::serve(
                listener_a,
                discovery::DiscoveryStore::new(discovery::DiscoveryMode::Hosted),
            ));

            let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url_b = format!("http://{}", listener_b.local_addr().unwrap());
            let srv_b = tokio::spawn(discovery::serve(
                listener_b,
                discovery::DiscoveryStore::new(discovery::DiscoveryMode::SelfHosted),
            ));

            let spawn_real_node = |dir: &std::path::Path, name: &'static str| {
                let dir = dir.to_path_buf();
                async move {
                    let sys = RealSystem::new(&dir).unwrap();
                    let key = load_or_create_device_key(&sys).unwrap();
                    let tr = IrohTransport::bind(key.to_seed(), IrohConfig::local_only()).await.unwrap();
                    let node = Rc::new(Node::new(tr, sys, name).unwrap());
                    let (ctl_tx, mut ctl_rx) = mpsc::channel(32);
                    let handle = tokio::task::spawn_local(async move {
                        let _ = node.run(&mut ctl_rx).await;
                    });
                    (ctl_tx, handle)
                }
            };

            let dir_admin = tempfile::tempdir().unwrap();
            let dir_a = tempfile::tempdir().unwrap();
            let dir_b = tempfile::tempdir().unwrap();
            let dir_rej = tempfile::tempdir().unwrap();

            let (admin, h_admin) = spawn_real_node(dir_admin.path(), "admin").await;
            let (mut dev_a, mut h_a) = spawn_real_node(dir_a.path(), "dev-a").await;
            let (dev_b, h_b) = spawn_real_node(dir_b.path(), "dev-b").await;
            let (dev_rej, h_rej) = spawn_real_node(dir_rej.path(), "dev-rej").await;

            let init = match ctl(&admin, CtlRequest::Init { name: Some("admin".into()) }, None).await {
                CtlResponse::Init(r) => r,
                other => panic!("expected Init, got {other:?}"),
            };
            let net_hex = NodeId(init.root.0).to_string();

            // Hosted-mode discovery server flow + duplicate request idempotency.
            let invite_a = match ctl(
                &admin,
                CtlRequest::EnrollmentInvite {
                    ttl_secs: Some(3600),
                    discovery_url: Some(url_a.clone()),
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentInvite(r) => r.invite,
                other => panic!("expected EnrollmentInvite, got {other:?}"),
            };

            let req_a1 = match ctl(
                &dev_a,
                CtlRequest::EnrollmentRequest {
                    invite: invite_a.clone(),
                    name: Some("dev-a".into()),
                    platform: Some("linux".into()),
                    discovery_url: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected EnrollmentRequest, got {other:?}"),
            };
            let req_a2 = match ctl(
                &dev_a,
                CtlRequest::EnrollmentRequest {
                    invite: invite_a.clone(),
                    name: Some("dev-a".into()),
                    platform: Some("linux".into()),
                    discovery_url: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected idempotent EnrollmentRequest, got {other:?}"),
            };
            assert_eq!(req_a1.record.request_id, req_a2.record.request_id);

            let list = match ctl(&admin, CtlRequest::EnrollmentList, None).await {
                CtlResponse::EnrollmentList(l) => l,
                other => panic!("expected EnrollmentList, got {other:?}"),
            };
            assert_eq!(list.records.len(), 1);
            assert_eq!(list.records[0].challenge_sas, req_a1.record.challenge_sas);

            let dec_a = match ctl(
                &admin,
                CtlRequest::EnrollmentApprove {
                    request_id: req_a1.record.request_id.to_hex(),
                    name: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentDecision(d) => d,
                other => panic!("expected approve, got {other:?}"),
            };
            assert!(dec_a.delivered);

            let st_a = match ctl(&dev_a, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected joined, got {other:?}"),
            };
            assert!(st_a.joined);
            assert_eq!(st_a.roster_version, Some(2));

            match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
                CtlResponse::Status(s) => assert!(s.online),
                other => panic!("real iroh dev-a -> admin must be online, got {other:?}"),
            }

            // Restart dev-a on real disk -> reconnects without re-approval.
            h_a.abort();
            let _ = h_a.await;
            (dev_a, h_a) = spawn_real_node(dir_a.path(), "dev-a").await;
            match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
                CtlResponse::Status(s) => assert!(s.online),
                other => panic!("real restarted dev-a must reconnect, got {other:?}"),
            }

            // Shut down provider A (outage) -> dev-a keeps working over cached grant!
            srv_a.abort();
            match ctl(&dev_a, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
                CtlResponse::Status(s) => assert!(s.online),
                other => panic!("real dev-a must survive discovery outage, got {other:?}"),
            }

            // Migrate to SelfHosted provider B and preserve network_id and the existing grant.
            let mig = match ctl(
                &admin,
                CtlRequest::DiscoveryMigrate {
                    url: url_b.clone(),
                    pinned_ca_sha256: None,
                },
                None,
            )
            .await
            {
                CtlResponse::DiscoveryConfig(c) => c,
                other => panic!("expected migrate success, got {other:?}"),
            };
            assert!(mig.published);
            assert_eq!(mig.discovery_url.as_deref(), Some(url_b.as_str()));
            assert!(mig.pinned_ca_sha256.is_none());

            let invite_b = match ctl(
                &admin,
                CtlRequest::EnrollmentInvite { ttl_secs: Some(3600), discovery_url: None },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentInvite(r) => {
                    assert_eq!(r.network_id, net_hex);
                    assert_eq!(r.discovery_url.as_deref(), Some(url_b.as_str()));
                    r.invite
                }
                other => panic!("expected invite on provider B, got {other:?}"),
            };

            let req_b = match ctl(
                &dev_b,
                CtlRequest::EnrollmentRequest {
                    invite: invite_b.clone(),
                    name: Some("dev-b".into()),
                    platform: Some("android".into()),
                    discovery_url: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected req_b, got {other:?}"),
            };
            let dec_b = match ctl(
                &admin,
                CtlRequest::EnrollmentApprove {
                    request_id: req_b.record.request_id.to_hex(),
                    name: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentDecision(d) => d,
                other => panic!("expected approve dev-b, got {other:?}"),
            };
            assert!(dec_b.delivered);
            let st_b = match ctl(&dev_b, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected joined dev-b, got {other:?}"),
            };
            assert!(st_b.joined);
            match ctl(&dev_b, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
                CtlResponse::Status(s) => assert!(s.online),
                other => panic!("dev-b must reach admin via real iroh, got {other:?}"),
            }

            // Reject dev-rej on self-hosted provider B.
            let req_rej = match ctl(
                &dev_rej,
                CtlRequest::EnrollmentRequest {
                    invite: invite_b,
                    name: Some("dev-rej".into()),
                    platform: Some("linux".into()),
                    discovery_url: None,
                },
                None,
            )
            .await
            {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected req_rej, got {other:?}"),
            };
            let _ = ctl(
                &admin,
                CtlRequest::EnrollmentReject {
                    request_id: req_rej.record.request_id.to_hex(),
                    reason: Some("未确认指纹".into()),
                },
                None,
            )
            .await;
            let st_rej = match ctl(&dev_rej, CtlRequest::EnrollmentStatus { request_id: None }, None).await {
                CtlResponse::EnrollmentRequest(r) => r,
                other => panic!("expected rejected status, got {other:?}"),
            };
            assert!(!st_rej.joined);
            assert_eq!(st_rej.record.status, EnrollmentStatus::Rejected);

            // Revoke dev-b and verify fail-closed.
            match ctl(
                &admin,
                CtlRequest::EnrollmentRevoke { device: "dev-b".into(), reason: Some("撤销测试".into()) },
                None,
            )
            .await
            {
                CtlResponse::Membership(m) => assert_eq!(m.name, "dev-b"),
                other => panic!("expected revoke, got {other:?}"),
            }
            match ctl(&dev_b, CtlRequest::RemoteStatus { node: "admin".into() }, None).await {
                CtlResponse::Error(e) => assert_eq!(e.code, ErrorCode::Denied),
                other => panic!("revoked dev-b must fail-closed, got {other:?}"),
            }

            // Negative security verification: wrong network, substituted device key, unauthorized approver.
            let root_a = SecretKey::from_seed([11; 32]);
            let root_b = SecretKey::from_seed([22; 32]);
            let dev_key = SecretKey::from_seed([33; 32]);
            let attacker_key = SecretKey::from_seed([44; 32]);
            let now = Timestamp(1_767_225_600_000);
            let req_id = RequestId([77; 16]);
            let roster_a = Roster {
                root: root_a.public(),
                version: 2,
                devices: vec![Device {
                    node_id: NodeId(dev_key.public().0),
                    name: "dev".into(),
                    role: DeviceRole::Member,
                    added_at: now,
                }],
                revoked_agents: vec![],
                web_keys: vec![],
                anchor: None,
            };
            let signed_roster_a = roster_a.clone().sign(&root_a);
            let grant_for_dev = MembershipGrant {
                grant_id: GrantId([88; 16]),
                network_id: root_a.public(),
                device_id: NodeId(dev_key.public().0),
                device_name: "dev".into(),
                role: DeviceRole::Member,
                capabilities: vec!["member".into()],
                issued_at: now,
                expires_at: Timestamp(now.0 + 60_000),
                issuer: NodeId(root_a.public().0),
                roster_version: 2,
            }
            .sign(&root_a);
            let forged_decision = EnrollmentDecision {
                network_id: root_a.public(),
                request_id: req_id,
                device_id: NodeId(dev_key.public().0),
                decided_at: now,
                decided_by: NodeId(attacker_key.public().0),
                kind: EnrollmentDecisionKind::Approved {
                    grant: Box::new(grant_for_dev.clone()),
                    roster: Box::new(signed_roster_a.clone()),
                    addrs: vec![],
                },
            }
            .sign(&attacker_key);
            assert!(forged_decision
                .verify(&root_a.public(), &req_id, &NodeId(dev_key.public().0), now)
                .is_err());
            assert!(grant_for_dev
                .verify(&root_b.public(), &NodeId(dev_key.public().0), now, Some(&roster_a))
                .is_err());
            assert!(grant_for_dev
                .verify(&root_a.public(), &NodeId(attacker_key.public().0), now, Some(&roster_a))
                .is_err());
            let mut q = EnrollmentQueue::default();
            let wrong_net_req = EnrollmentRequest {
                request_id: req_id,
                network_id: root_b.public(),
                device_id: NodeId(dev_key.public().0),
                device_name: "dev".into(),
                platform: "linux".into(),
                addr_hint: String::new(),
                challenge_nonce: [1; 16],
                provider_url: url_b.clone(),
                created_at: now,
                expires_at: Timestamp(now.0 + 60_000),
            }
            .sign(&dev_key);
            assert!(q.submit(&wrong_net_req, &root_a.public(), now).is_err());

            srv_b.abort();
            h_admin.abort();
            h_a.abort();
            h_b.abort();
            h_rej.abort();
        })
        .await;
}

fn spawn_official_test_node(
    sim: &mut turmoil::Sim,
    host: &'static str,
    seed: u64,
    clock: SimClock,
    official: Option<&'static str>,
    disabled: bool,
    tx_out: mpsc::Sender<mpsc::Sender<CtlCall>>,
) {
    sim.host(host, move || {
        let clk = clock.clone();
        let tx_out = tx_out.clone();
        async move {
            let sys = SimSystem::new(SimDisk::default(), seed, clk);
            let key = load_or_create_device_key(&sys).unwrap();
            let me = NodeId(key.public().0);
            let tr = SimTransport::bind(me, host).await.unwrap();
            let node = Node::new(tr, sys, host).unwrap();
            node.set_official_discovery_url(official.map(str::to_string));
            node.set_discovery_disabled(disabled);
            let (ctl_tx, mut ctl_rx) = mpsc::channel(32);
            let _ = tx_out.send(ctl_tx).await;
            let _ = node.run(&mut ctl_rx).await;
            Ok::<(), Box<dyn std::error::Error>>(())
        }
    });
}

#[test]
fn sim_official_hosted_discovery_default_opt_out_and_explicit_override() {
    // covers: R275
    sim_discovery_reset();
    let clock = SimClock::default();
    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(300))
        .build();

    let (admin_tx, mut admin_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (optout_tx, mut optout_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (fail_tx, mut fail_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (dev_ok_tx, mut dev_ok_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (dev_none_tx, mut dev_none_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);

    spawn_official_test_node(&mut sim, "admin", 11, clock.clone(), Some("http://official.sim"), false, admin_tx);
    spawn_official_test_node(&mut sim, "optout", 12, clock.clone(), Some("http://official.sim"), true, optout_tx);
    spawn_official_test_node(&mut sim, "adminfail", 13, clock.clone(), Some("http://official-fail.sim"), false, fail_tx);
    spawn_official_test_node(&mut sim, "devok", 14, clock.clone(), Some("http://official.sim"), false, dev_ok_tx);
    spawn_official_test_node(&mut sim, "devnone", 15, clock.clone(), None, false, dev_none_tx);

    sim.client("driver", async move {
        let admin = admin_rx.recv().await.unwrap();
        let optout = optout_rx.recv().await.unwrap();
        let adminfail = fail_rx.recv().await.unwrap();
        let dev_ok = dev_ok_rx.recv().await.unwrap();
        let dev_none = dev_none_rx.recv().await.unwrap();

        for (node, name) in [(&admin, "admin"), (&optout, "optout"), (&adminfail, "adminfail")] {
            match ctl(node, CtlRequest::Init { name: Some(name.into()) }, None).await {
                CtlResponse::Init(_) => {}
                other => panic!("expected Init, got {other:?}"),
            }
        }

        // 1. 配置了官方托管地址就报告 official_default_deployed，并在未显式给 --discovery 时作为默认。
        match ctl(&admin, CtlRequest::DiscoveryStatus, None).await {
            CtlResponse::DiscoveryConfig(cfg) => {
                assert!(cfg.official_default_deployed);
                assert!(cfg.discovery_url.is_none());
            }
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        }
        match ctl(&admin, CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: None }, None).await {
            CtlResponse::EnrollmentInvite(rep) => {
                assert_eq!(rep.discovery_url.as_deref(), Some("http://official.sim"));
            }
            other => panic!("expected EnrollmentInvite, got {other:?}"),
        }
        // 显式 --discovery 仍优先（即使已发布过官方托管地址）。
        match ctl(
            &admin,
            CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: Some("http://selfhosted.sim/".into()) },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentInvite(rep) => {
                assert_eq!(rep.discovery_url.as_deref(), Some("http://selfhosted.sim"));
            }
            other => panic!("expected EnrollmentInvite, got {other:?}"),
        }

        // 2. --no-discovery 关闭托管默认：邀请不填发现服务，申请端未启用托管默认时给出可执行提示。
        let inv_optout = match ctl(&optout, CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: None }, None).await {
            CtlResponse::EnrollmentInvite(rep) => {
                assert!(rep.discovery_url.is_none());
                rep
            }
            other => panic!("expected EnrollmentInvite, got {other:?}"),
        };
        match ctl(
            &dev_none,
            CtlRequest::EnrollmentRequest {
                invite: inv_optout.invite.clone(),
                name: Some("devnone".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::Error(e) => {
                assert_eq!(e.code, ErrorCode::InvalidInput);
                assert!(e.message.contains("官方托管发现"), "{}", e.message);
                assert!(e.message.contains("--discovery"), "{}", e.message);
            }
            other => panic!("request without discovery must fail when official default is disabled, got {other:?}"),
        }
        // 申请端启用了官方托管默认时，邀请里没带地址也能提交申请。
        match ctl(
            &dev_ok,
            CtlRequest::EnrollmentRequest {
                invite: inv_optout.invite.clone(),
                name: Some("devok".into()),
                platform: Some("linux".into()),
                discovery_url: None,
            },
            None,
        )
        .await
        {
            CtlResponse::EnrollmentRequest(r) => {
                assert_eq!(r.record.provider_url, "http://official.sim");
                assert_eq!(r.record.status, EnrollmentStatus::Pending);
                assert!(!r.joined);
            }
            other => panic!("expected EnrollmentRequest, got {other:?}"),
        }

        // 3. 托管默认不可达时，错误信息点明是官方托管并提示 --discovery 逃生通道。
        sim_discovery_set_offline("http://official-fail.sim", true);
        match ctl(&adminfail, CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: None }, None).await {
            CtlResponse::Error(e) => {
                assert_eq!(e.code, ErrorCode::Unreachable);
                assert!(e.message.contains("无法访问官方托管发现服务"), "{}", e.message);
                assert!(e.message.contains("--discovery"), "{}", e.message);
            }
            other => panic!("expected unreachable official discovery error, got {other:?}"),
        }
        sim_discovery_set_offline("http://official-fail.sim", false);
        Ok(())
    });
}

#[test]
fn sim_r278_persisted_and_self_hosted_take_precedence_over_official_default() {
    // covers: R278
    sim_discovery_reset();
    let clock = SimClock::default();
    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(300))
        .build();

    let (persist_tx, mut persist_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);
    let (none_tx, mut none_rx) = mpsc::channel::<mpsc::Sender<CtlCall>>(2);

    spawn_official_test_node(&mut sim, "persist", 21, clock.clone(), Some("http://official.sim"), false, persist_tx);
    spawn_official_test_node(&mut sim, "undeployed", 22, clock.clone(), None, false, none_tx);

    sim.client("driver", async move {
        let persist = persist_rx.recv().await.unwrap();
        let undeployed = none_rx.recv().await.unwrap();

        for (node, name) in [(&persist, "persist"), (&undeployed, "undeployed")] {
            match ctl(node, CtlRequest::Init { name: Some(name.into()) }, None).await {
                CtlResponse::Init(_) => {}
                other => panic!("expected Init, got {other:?}"),
            }
        }

        // 1. 已持久化/迁移到的自建发现服务优先于官方托管默认：托管地址永远不会覆盖显式或持久化配置。
        match ctl(&persist, CtlRequest::DiscoveryMigrate { url: "http://self-hosted.sim".into(), pinned_ca_sha256: None }, None).await {
            CtlResponse::DiscoveryConfig(cfg) => assert_eq!(cfg.discovery_url.as_deref(), Some("http://self-hosted.sim")),
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        }
        match ctl(&persist, CtlRequest::DiscoveryStatus, None).await {
            CtlResponse::DiscoveryConfig(cfg) => {
                assert!(cfg.official_default_deployed);
                assert_eq!(cfg.discovery_url.as_deref(), Some("http://self-hosted.sim"));
            }
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        }
        match ctl(&persist, CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: None }, None).await {
            CtlResponse::EnrollmentInvite(rep) => assert_eq!(rep.discovery_url.as_deref(), Some("http://self-hosted.sim")),
            other => panic!("expected invite with persisted self-hosted URL, got {other:?}"),
        }

        // 2. 官方托管默认未部署（旧行为）：邀请不带发现服务地址，与改动前一致。
        match ctl(&undeployed, CtlRequest::DiscoveryStatus, None).await {
            CtlResponse::DiscoveryConfig(cfg) => {
                assert!(!cfg.official_default_deployed);
                assert!(cfg.discovery_url.is_none());
            }
            other => panic!("expected DiscoveryConfig, got {other:?}"),
        }
        match ctl(&undeployed, CtlRequest::EnrollmentInvite { ttl_secs: Some(600), discovery_url: None }, None).await {
            CtlResponse::EnrollmentInvite(rep) => assert!(rep.discovery_url.is_none()),
            other => panic!("expected invite without discovery URL, got {other:?}"),
        }
        Ok(())
    });
}
