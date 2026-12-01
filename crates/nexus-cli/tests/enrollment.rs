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

        let init = w.cli_ok("admin", &["init", "--name", "admin"]).await;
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
        let pin = "cd".repeat(32);
        let mig = w.cli_ok("admin", &["discovery", "migrate", &url_b, "--pin-sha256", &pin]).await;
        assert_eq!(mig["published"], true);
        assert_eq!(mig["discovery_url"], url_b);
        assert_eq!(mig["pinned_ca_sha256"], pin);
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
            assert_eq!(ui_disc["pinned_ca_sha256"], pin);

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
        w.cli_ok("admin", &["init", "--name", "admin"]).await;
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
