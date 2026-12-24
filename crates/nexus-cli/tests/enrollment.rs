//! 设备审批入网与官方兼容/自建发现服务 CLI + 管理接口验收场景（R122、R123）。
//!
//! 同一份 CLI 流程在仿真后端与真实多进程后端上验证；真实后端同时验证 CLI 与
//! `nexus_cli::management::query` 复用同一常驻程序后端。

use nexus_cli::management::{query, Request};
use nexus_cli::UnixCtl;
use nexus_fabric_iroh::discovery;
use nexus_testkit::{scenario, World};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::TcpListener;

async fn spawn_real_discovery(mode: discovery::DiscoveryMode) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let store = discovery::DiscoveryStore::new(mode);
    let handle = tokio::spawn(async move {
        let _ = discovery::serve(listener, store).await;
    });
    (url, handle)
}

scenario! {
    name: cli_enroll_approve_reject_revoke_and_migrate,
    covers: "R122, R123",
    nodes: ["admin", "phone", "tablet", "guest"],
    real: yes,
    run: |w: World| async move {
        let (url_a, srv_a, url_b, srv_b) = if w.is_real() {
            let (ua, sa) = spawn_real_discovery(discovery::DiscoveryMode::Hosted).await;
            let (ub, sb) = spawn_real_discovery(discovery::DiscoveryMode::SelfHosted).await;
            (ua, Some(sa), ub, Some(sb))
        } else {
            ("http://disc-cli-a.sim".to_string(), None, "http://disc-cli-b.sim".to_string(), None)
        };

        let init = w.cli_ok("admin", &["init", "--skip-recovery-check", "--name", "admin"]).await;
        let net_id = init["root"].as_str().unwrap().to_string();

        // 默认官方生产发现服务尚未部署
        let disc0 = w.cli_ok("admin", &["discovery", "status"]).await;
        assert_eq!(disc0["official_default_deployed"], false);

        // 生成邀请并提交申请
        let inv = w.cli_ok("admin", &["enroll", "invite", "--discovery", &url_a]).await;
        let invite = inv["invite"].as_str().unwrap().to_string();
        assert!(invite.starts_with("nxi1-"));
        assert_eq!(inv["network_id"], net_id);

        let req1 = w.cli_ok("phone", &["enroll", "request", &invite, "--name", "phone", "--platform", "android"]).await;
        assert_eq!(req1["joined"], false);
        assert_eq!(req1["record"]["status"], "pending");
        let req_id = req1["record"]["request_id"].as_str().unwrap().to_string();
        let sas = req1["record"]["challenge_sas"].as_str().unwrap().to_string();
        assert_eq!(sas.len(), 9);

        // 重复提交幂等
        let req1_dup = w.cli_ok("phone", &["enroll", "request", &invite, "--name", "phone", "--platform", "android"]).await;
        assert_eq!(req1_dup["record"]["request_id"], req_id);
        assert_eq!(req1_dup["record"]["challenge_sas"], sas);

        // 管理员列表可见 SAS 与指纹
        let list = w.cli_ok("admin", &["enroll", "list"]).await;
        assert_eq!(list["records"].as_array().unwrap().len(), 1);
        assert_eq!(list["records"][0]["challenge_sas"], sas);
        assert_eq!(list["records"][0]["platform"], "android");
        assert!(!list["records"][0]["fingerprint"].as_str().unwrap().is_empty());

        // 批准 phone 并让其自动入网
        let approved = w.cli_ok("admin", &["enroll", "approve", &req_id]).await;
        assert_eq!(approved["delivered"], true);
        assert_eq!(approved["record"]["status"], "approved");

        let st = w.cli_ok("phone", &["enroll", "status"]).await;
        assert_eq!(st["joined"], true);
        assert_eq!(st["record"]["status"], "approved");
        assert_eq!(st["roster_version"], 2);
        assert_eq!(w.cli_ok("phone", &["status", "admin"]).await["online"], true);

        // 拒绝 guest
        let req_guest = w.cli_ok("guest", &["enroll", "request", &invite, "--name", "guest", "--platform", "linux"]).await;
        let guest_id = req_guest["record"]["request_id"].as_str().unwrap().to_string();
        let rejected = w.cli_ok("admin", &["enroll", "reject", &guest_id, "--reason", "未知设备"]).await;
        assert_eq!(rejected["record"]["status"], "rejected");
        let st_guest = w.cli_ok("guest", &["enroll", "status"]).await;
        assert_eq!(st_guest["joined"], false);
        assert_eq!(st_guest["record"]["status"], "rejected");
        assert_eq!(st_guest["record"]["reason"], "未知设备");

        // 发现服务迁移（不改 network_id，不作废 phone 授权）
        let mig = w.cli_ok("admin", &["discovery", "migrate", &url_b]).await;
        assert_eq!(mig["published"], true);
        assert_eq!(mig["discovery_url"], url_b);
        assert!(mig["pinned_ca_sha256"].is_null());
        assert_eq!(w.cli_ok("phone", &["status", "admin"]).await["online"], true);

        // 新设备经自建发现服务 B 入网
        let inv_b = w.cli_ok("admin", &["enroll", "invite"]).await;
        assert_eq!(inv_b["network_id"], net_id);
        assert_eq!(inv_b["discovery_url"], url_b);
        let req_tab = w.cli_ok("tablet", &["enroll", "request", inv_b["invite"].as_str().unwrap(), "--name", "tablet", "--platform", "android"]).await;
        let tab_id = req_tab["record"]["request_id"].as_str().unwrap().to_string();
        let _ = w.cli_ok("admin", &["enroll", "approve", &tab_id]).await;
        let st_tab = w.cli_ok("tablet", &["enroll", "status"]).await;
        assert_eq!(st_tab["joined"], true);
        assert_eq!(w.cli_ok("tablet", &["status", "admin"]).await["online"], true);

        // 撤销 tablet 并验证 fail-closed
        let rev = w.cli_ok("admin", &["enroll", "revoke", "tablet", "--reason", "设备遗失"]).await;
        assert_eq!(rev["name"], "tablet");
        let denied = w.cli("tablet", &["status", "admin", "--json"]).await;
        assert_eq!(denied.code, 105, "revoked device must fail-closed: {}", denied.stderr);

        // 真实后端同时验证管理 UI 适配层（nexus_cli::management）与 CLI 共用同一后端数据
        if w.is_real() {
            let ctl = UnixCtl::new(&w.data_dir("admin"), None);
            let ui_list = query(&ctl, Request::EnrollmentList {}).await.unwrap();
            let cli_list = w.cli_ok("admin", &["enroll", "list"]).await;
            assert_eq!(ui_list["records"], cli_list["records"]);
            assert_eq!(ui_list["audit"], cli_list["audit"]);
            let ui_disc = query(&ctl, Request::DiscoveryStatus {}).await.unwrap();
            assert_eq!(ui_disc["discovery_url"], url_b);
            assert_eq!(ui_disc["official_default_deployed"], false);
            assert!(ui_disc["pinned_ca_sha256"].is_null());

            let mgmt_rev = query(
                &ctl,
                serde_json::from_value(json!({
                    "operation": "enrollment_revoke",
                    "device": "phone",
                    "reason": "管理界面撤销"
                }))
                .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(mgmt_rev["name"], "phone");
            let phone_denied = w.cli("phone", &["status", "admin", "--json"]).await;
            assert_eq!(phone_denied.code, 105, "revoked phone must fail-closed: {}", phone_denied.stderr);
        }

        if let Some(h) = srv_a { h.abort(); }
        if let Some(h) = srv_b { h.abort(); }
    },
}

scenario! {
    name: cli_enroll_expiry_and_agent_forbidden,
    covers: "R122, R123",
    nodes: ["admin", "late"],
    real: (pending "推进时间 11 分钟验证过期：只在仿真里测"),
    run: |w: World| async move {
        w.cli_ok("admin", &["init", "--skip-recovery-check", "--name", "admin"]).await;
        let inv = w.cli_ok("admin", &["enroll", "invite", "--discovery", "http://disc-exp.sim"]).await;
        let invite = inv["invite"].as_str().unwrap().to_string();

        // agent 凭据调用入网与发现管理命令必须全部拒绝（105）
        let issued = w.cli_ok("admin", &["agent", "issue", "--label", "bot", "--grant", "node.info@**", "--ttl", "1h"]).await;
        let cred = issued["credential"].as_str().unwrap().to_string();
        for args in [
            vec!["--agent", &cred, "enroll", "list", "--json"],
            vec!["--agent", &cred, "enroll", "invite", "--json"],
            vec!["--agent", &cred, "discovery", "status", "--json"],
            vec!["--agent", &cred, "discovery", "migrate", "http://evil.sim", "--json"],
        ] {
            let out = w.cli("admin", &args).await;
            assert_eq!(out.code, 105, "agent must be denied for {args:?}: {}", out.stderr);
        }

        // 申请超时过期后不能批准
        let req = w.cli_ok("late", &["enroll", "request", &invite, "--name", "late"]).await;
        let req_id = req["record"]["request_id"].as_str().unwrap().to_string();
        let _ = w.cli_ok("admin", &["enroll", "list"]).await;
        w.advance(Duration::from_secs(11 * 60)).await;
        let st = w.cli_ok("late", &["enroll", "status"]).await;
        assert_eq!(st["record"]["status"], "expired");
        let late_approve = w.cli("admin", &["enroll", "approve", &req_id, "--json"]).await;
        assert_eq!(late_approve.code, 106, "stderr: {}", late_approve.stderr);
        let parsed: Value = serde_json::from_str(&late_approve.stderr).unwrap();
        assert_eq!(parsed["error"], "invalid_state");
    },
}

scenario! {
    name: ordinary_enrollment_requires_a_live_delegation_and_full_confirmation,
    covers: "R122",
    nodes: ["admin", "phone", "applicant", "second"],
    real: yes,
    run: |w: World| async move {
        let (url, server) = if w.is_real() {
            let (url, server) = spawn_real_discovery(discovery::DiscoveryMode::Hosted).await;
            (url, Some(server))
        } else {
            ("http://disc-mobile-approval.sim".to_string(), None)
        };
        w.cli_ok("admin", &["init", "--skip-recovery-check", "--name", "admin"]).await;
        let invite = w.cli_ok("admin", &["enroll", "invite", "--discovery", &url]).await;
        let invite = invite["invite"].as_str().unwrap();
        let phone = w.cli_ok("phone", &["enroll", "request", invite, "--name", "phone"]).await;
        w.cli_ok("admin", &["enroll", "approve", phone["record"]["request_id"].as_str().unwrap()]).await;
        assert_eq!(w.cli_ok("phone", &["enroll", "status"]).await["joined"], true);
        assert_ne!(w.cli("phone", &["enroll", "approver", "inbox", "admin"]).await.code, 0);

        w.cli_ok("admin", &["enroll", "approver", "grant", "phone"]).await;
        let pending = w.cli_ok("applicant", &["enroll", "request", invite, "--name", "applicant"]).await;
        let id = pending["record"]["request_id"].as_str().unwrap();
        let correct = pending["record"]["challenge_sas"].as_str().unwrap();
        let admin_device = w.cli_ok("phone", &["ls"]).await;
        let signer_id = admin_device["devices"].as_array().unwrap().iter()
            .find(|row| row["name"] == "admin").unwrap()["node_id"].as_str().unwrap();
        let signer = format!("node:{signer_id}");
        assert_ne!(w.cli("phone", &["enroll", "approver", "inbox", "node:admin"]).await.code, 0);
        let report = w.cli_ok("phone", &["enroll", "approver", "inbox", &signer]).await;
        assert_eq!(report["inbox"]["pending"][0]["request_id"], id);
        assert!(report["inbox"]["pending"][0].get("challenge_sas").is_none());
        let command = ["enroll", "approver", "approve", &signer, id, "--json"];
        assert_ne!(w.cli_with_stdin("phone", &command, b"1234\n").await.code, 0);
        let wrong: &[u8] = if correct == "AAAA-0000" { b"BBBB-0000\n" } else { b"AAAA-0000\n" };
        assert_ne!(w.cli_with_stdin("phone", &command, wrong).await.code, 0);
        let approval = w.cli_with_stdin("phone", &command, format!("{correct}\n").as_bytes()).await;
        assert_eq!(approval.code, 0, "{}", approval.stderr);
        let output: Value = serde_json::from_str(&approval.stdout).unwrap();
        assert_eq!(output["decision"]["delivered"], true);
        assert_eq!(w.cli_ok("applicant", &["enroll", "status"]).await["joined"], true);
        assert_ne!(w.cli_with_stdin("phone", &command, format!("{correct}\n").as_bytes()).await.code, 0);

        let more = w.cli_ok("second", &["enroll", "request", invite, "--name", "second"]).await;
        let next = more["record"]["request_id"].as_str().unwrap();
        w.cli_ok("admin", &["enroll", "approver", "revoke", "phone"]).await;
        assert_ne!(w.cli("phone", &["enroll", "approver", "deny", "admin", next]).await.code, 0);
        let state = w.cli_ok("second", &["enroll", "status"]).await;
        assert_eq!(state["record"]["status"], "pending");
        w.take_offline("admin");
        assert_ne!(w.cli("phone", &["enroll", "approver", "deny", "admin", next]).await.code, 0);
        if let Some(server) = server { server.abort(); }
    },
}

#[test]
fn official_hosted_invite_and_discovery_status_notice() {
    // covers: R275
    use nexus_cli::enrollment::{discovery_output, invite_output};
    use nexus_core_proto::Timestamp;
    use nexus_wire::{DiscoveryConfigReport, EnrollmentInviteReport};

    let invite = EnrollmentInviteReport {
        invite: "nxi1-test".into(),
        network_id: "net-test".into(),
        discovery_url: Some("https://disc.example.com".into()),
        expires_at: Timestamp(1),
    };
    let hosted_text = invite_output(&invite, true, false);
    assert!(hosted_text.contains("官方托管发现服务"), "{hosted_text}");
    assert!(hosted_text.contains("不承载、不查看你的数据流量"), "{hosted_text}");
    assert!(hosted_text.contains("--discovery"), "{hosted_text}");
    let hosted_json: Value = serde_json::from_str(&invite_output(&invite, true, true)).unwrap();
    assert_eq!(hosted_json["official_hosted"], true);
    assert_eq!(hosted_json["discovery_url"], "https://disc.example.com");
    let plain = invite_output(&invite, false, false);
    assert!(!plain.contains("官方托管"), "{plain}");
    let plain_json: Value = serde_json::from_str(&invite_output(&invite, false, true)).unwrap();
    assert_eq!(plain_json["official_hosted"], false);

    let mut disc = DiscoveryConfigReport {
        discovery_url: None,
        pinned_ca_sha256: None,
        official_default_deployed: true,
        revision: 0,
        published: false,
        publish_error: None,
        peers_notified: 0,
        peers_unreachable: Vec::new(),
    };
    let deployed = discovery_output(&disc, false);
    assert!(deployed.contains("官方生产默认服务：已部署"), "{deployed}");
    assert!(deployed.contains("不承载、不查看数据流量"), "{deployed}");
    disc.official_default_deployed = false;
    let undeployed = discovery_output(&disc, false);
    assert!(undeployed.contains("官方生产默认服务：尚未部署（需使用自建或托管兼容地址）"), "{undeployed}");
    assert!(!undeployed.contains("不承载"), "{undeployed}");
}

#[test]
fn r278_request_output_official_hosted_notice() {
    // covers: R278
    use nexus_cli::enrollment::request_output;
    use nexus_core_proto::enrollment::{EnrollmentRecord, EnrollmentStatus, RequestId};
    use nexus_core_proto::{PublicKey, Timestamp};
    use nexus_wire::EnrollmentRequestReport;

    let record = EnrollmentRecord {
        request_id: RequestId([3; 16]),
        network_id: PublicKey([1; 32]),
        device_id: nexus_core_proto::NodeId([2; 32]),
        fingerprint: "fp".into(),
        device_name: "phone".into(),
        platform: "android".into(),
        addr_hint: String::new(),
        provider_url: "https://official.example.com".into(),
        challenge_sas: "ABC-12345".into(),
        created_at: Timestamp(1),
        expires_at: Timestamp(100),
        status: EnrollmentStatus::Pending,
        decided_at: None,
        decided_by: None,
        reason: None,
        grant_id: None,
    };
    let report = EnrollmentRequestReport { record, joined: false, roster_version: None, note: None };

    let hosted_text = request_output(&report, true, false);
    assert!(hosted_text.contains("官方托管"), "{hosted_text}");
    assert!(hosted_text.contains("不承载、不查看你的数据流量"), "{hosted_text}");
    assert!(hosted_text.contains("--no-discovery"), "{hosted_text}");
    let hosted_json: Value = serde_json::from_str(&request_output(&report, true, true)).unwrap();
    assert_eq!(hosted_json["official_hosted"], true);
    assert_eq!(hosted_json["record"]["provider_url"], "https://official.example.com");

    let plain = request_output(&report, false, false);
    assert!(!plain.contains("官方托管"), "{plain}");
    let plain_json: Value = serde_json::from_str(&request_output(&report, false, true)).unwrap();
    assert_eq!(plain_json["official_hosted"], false);
}
