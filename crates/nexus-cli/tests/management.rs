//! The native management adapter uses the same owner endpoint as the CLI.

use nexus_cli::management::{open_desktop_service, query, Request};
use nexus_cli::{call, UnixCtl};
use nexus_net_core::route::{Matcher, Outbound, Rule};
use nexus_testkit::{scenario, Service, World};
use nexus_wire::{CtlRequest, CtlResponse, ErrorCode};
use serde_json::{json, Value};
use std::sync::Arc;

fn request(value: Value) -> Request {
    serde_json::from_value(value).expect("management operation")
}

scenario! {
    name: management_reads_the_owner_endpoint_and_opens_an_authorized_service,
    covers: "R100, R101, R121",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint and loopback listener"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let port = w.serve("home", Service::Http("hello from home".into())).await.to_string();
        w.cli_ok("home", &[
            "publish", "test", "--port", &port, "--proto", "tcp", "--env", "PRIVATE_HINT=test-secret",
        ]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let native = query(&ctl, Request::Devices {}).await.unwrap();
        let cli = w.cli_ok("laptop", &["ls"]).await;
        for device in native["devices"].as_array().unwrap() {
            let cli_device = cli["devices"].as_array().unwrap().iter()
                .find(|row| row["name"] == device["name"]).expect("same device in CLI");
            assert_eq!(device["online"], cli_device["online"]);
        }
        let services = query(&ctl, request(json!({"operation":"services","device":"home"}))).await.unwrap();
        assert_eq!(services["services"][0], json!({"name":"test","protocol":"tcp"}));
        assert!(!services.to_string().contains("test-secret"));
        let health_request = |probe| request(json!({
            "operation":"service_health","device":"home","service":"test","probe":probe
        }));
        let unmeasured = query(&ctl, health_request(false)).await.unwrap();
        assert_eq!(unmeasured["health"]["state"], "unknown");
        assert!(unmeasured["health"]["connect_ms"].is_null());
        let measured = query(&ctl, health_request(true)).await.unwrap();
        assert_eq!(measured["health"]["reachable"], true);
        let cli_health = w.cli_ok("laptop", &["service", "health", "home/test"]).await;
        assert_eq!(measured["health"]["connect_ms"], cli_health["connect_ms"]);
        assert_eq!(measured["health"]["observed_at"], cli_health["observed_at"]);
        let flows = query(&ctl, Request::Flows {}).await.unwrap();
        assert_eq!(flows["source"], "observed");
        assert_eq!(flows["flows"], w.cli_ok("laptop", &["flow", "decisions", "--limit", "100"]).await["flows"]);
        let permit = Arc::new(tokio::sync::Semaphore::new(1)).acquire_owned().await.unwrap();
        let opened = open_desktop_service(ctl.clone(), "home".into(), "test".into(), permit).await.unwrap();
        let port = opened.address.strip_prefix("tcp://127.0.0.1:").unwrap().parse().unwrap();
        assert!(!opened.launched);
        let body = tokio::task::spawn_blocking(move || nexus_testkit::http_get(port, "/")).await.unwrap().unwrap();
        assert_eq!(body, "hello from home");

        w.cli_ok("laptop", &["dns", "add", "--id", "block-proof", "--domain-exact", "private-proof.test", "--block"]).await;
        let dns = query(&ctl, Request::DnsRules {}).await.unwrap();
        assert_eq!(dns["rules"][0]["id"], "block-proof");
        assert_eq!(dns["rules"][0]["action"], "BlockNxdomain");
        let result = query(&ctl, Request::DnsExplain { domain: "private-proof.test.".into() }).await.unwrap();
        assert_eq!(result["result"]["BlockedNxdomain"]["rule_id"], "block-proof");
        assert_eq!(result["source"], "predicted");
        let private = query(&ctl, Request::DnsExplain { domain: "web.home.internal".into() }).await.unwrap();
        assert_eq!(private["result"], "PrivateInternal");
        assert_eq!(query(&ctl, Request::DnsExplain { domain: "https://wrong.test:443".into() }).await.unwrap_err().code, "invalid_input");

        // Route edit preview is read-only; changed current rules invalidate it.
        let rule = json!({"match_kind":"domain_exact","value":"proof.test","action":{"kind":"reject"}});
        let preview = query(&ctl, request(json!({"operation":"rule_preview","rule":rule}))).await.unwrap();
        assert_eq!(preview["canApply"], true);
        let routes = query(&ctl, Request::Routes {}).await.unwrap();
        assert!(routes["rules"].as_array().unwrap().is_empty());
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "other.test", "--direct"]).await;
        let competing_write = CtlRequest::RouteAppendIfUnchanged {
            rule: Rule { matcher: Matcher::parse_domain_exact("proof.test").unwrap(), outbound: Outbound::Reject },
            expected: Vec::new(),
        };
        assert!(matches!(call(&ctl, competing_write).await.unwrap(), CtlResponse::Error(error)
            if error.code == ErrorCode::InvalidState));
        let stale = request(json!({"operation":"rule_apply","rule":rule,"preview":preview["preview"]}));
        assert_eq!(query(&ctl, stale).await.unwrap_err().code, "preview_stale");
        let preview = query(&ctl, request(json!({"operation":"rule_preview","rule":rule}))).await.unwrap();
        let current = request(json!({"operation":"rule_apply","rule":rule,"preview":preview["preview"]}));
        assert_eq!(query(&ctl, current).await.unwrap()["total"], 2);
        query(&ctl, Request::RuleRollback {}).await.unwrap();
        let routes = query(&ctl, Request::Routes {}).await.unwrap();
        assert_eq!(routes["rules"].as_array().unwrap().len(), 1);
        assert!(!routes.to_string().contains("proof.test"));

        // Safe rule deletion (R100, R101, R121): preview is read-only, reports conflict delta,
        // rejects stale concurrent mutations, saves LKG snapshot, and blocks agent credentials.
        assert_eq!(
            query(&ctl, request(json!({"operation":"rule_remove_preview","index":0}))).await.unwrap_err().code,
            "not_found"
        );
        assert_eq!(
            query(&ctl, request(json!({"operation":"rule_remove_preview","index":99}))).await.unwrap_err().code,
            "not_found"
        );
        // Add a broad rule followed by a shadowed rule so deleting the broad rule resolves 1 conflict.
        w.cli_ok("laptop", &["route", "add", "--domain", "shadow.test", "--direct"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "sub.shadow.test", "--reject"]).await;
        let remove_preview = query(&ctl, request(json!({"operation":"rule_remove_preview","index":2}))).await.unwrap();
        assert_eq!(remove_preview["index"], 2);
        assert_eq!(remove_preview["match"], "shadow.test");
        assert_eq!(remove_preview["remainingCount"], 2);
        assert_eq!(remove_preview["resolvedIssueCount"], 1);
        assert!(remove_preview["remainingIssues"].as_array().unwrap().is_empty());
        // Preview is strictly read-only.
        assert_eq!(query(&ctl, Request::Routes {}).await.unwrap()["rules"].as_array().unwrap().len(), 3);

        // Concurrent CLI write invalidates the delete preview and raw CAS call.
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "extra.test", "--direct"]).await;
        let stale_remove = request(json!({
            "operation": "rule_remove",
            "index": 2,
            "preview": remove_preview["preview"]
        }));
        assert_eq!(query(&ctl, stale_remove).await.unwrap_err().code, "preview_stale");
        let stale_cas = CtlRequest::RouteRemoveIfUnchanged { index: 2, expected: Vec::new() };
        assert!(matches!(call(&ctl, stale_cas).await.unwrap(), CtlResponse::Error(error)
            if error.code == ErrorCode::InvalidState));

        // Agent credential must never invoke RouteRemoveIfUnchanged.
        let agent = w.cli_ok("laptop", &["agent", "issue", "--label", "bot", "--ttl", "1h", "--grant", "node.info@**"]).await;
        let agent_cred = nexus_wire::AgentCredential::decode(agent["credential"].as_str().unwrap()).unwrap();
        let agent_ctl = UnixCtl::at_socket(w.agent_socket("laptop"), Some(agent_cred));
        let agent_attempt = CtlRequest::RouteRemoveIfUnchanged { index: 1, expected: Vec::new() };
        assert!(matches!(call(&agent_ctl, agent_attempt).await.unwrap(), CtlResponse::Error(error)
            if error.code == ErrorCode::Denied));

        // Re-preview and delete the broad rule, then roll back via LKG snapshot to restore it.
        let fresh_preview = query(&ctl, request(json!({"operation":"rule_remove_preview","index":2}))).await.unwrap();
        assert_eq!(fresh_preview["resolvedIssueCount"], 1);
        let removed = query(&ctl, request(json!({
            "operation": "rule_remove",
            "index": 2,
            "preview": fresh_preview["preview"]
        }))).await.unwrap();
        assert_eq!(removed["total"], 3);
        assert!(removed["audit"]["issues"].as_array().unwrap().is_empty());
        let after_rm = query(&ctl, Request::Routes {}).await.unwrap();
        assert_eq!(after_rm["rules"].as_array().unwrap().len(), 3);
        assert!(!after_rm["rules"].as_array().unwrap().iter().any(|r| r["match"] == "shadow.test"));

        query(&ctl, Request::RuleRollback {}).await.unwrap();
        let restored = query(&ctl, Request::Routes {}).await.unwrap();
        assert_eq!(restored["rules"].as_array().unwrap().len(), 4);
        assert_eq!(restored["rules"][1]["match"], "shadow.test");

        drop(ctl);
        // Disconnecting the management client cannot stop the independently running daemon.
        assert_eq!(w.cli_ok("laptop", &["status"]).await["online"], true);
    },
}

scenario! {
    name: management_connectivity_panel_controls_doctor_transit_and_gateway,
    covers: "R121, R126, R132, R134, R135",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let admin_ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let member_ctl = UnixCtl::new(&w.data_dir("home"), None);

        // Doctor returns structured connectivity snapshot matching the local node.
        let diag = query(&admin_ctl, request(json!({"operation":"connectivity_doctor","node":null}))).await.unwrap();
        assert_eq!(diag["node"], "laptop");
        assert!(diag["relays"].is_array());
        assert!(diag["rendezvous"].is_array());
        assert!(diag["peers"].as_array().unwrap().iter().any(|p| p["name"] == "home"));
        // R188：daemon 默认打开转接服务。
        assert_eq!(diag["transit"]["local_enabled"], true);
        assert!(diag["readAt"].is_u64());

        // Peer Transit two-key opt-in + admin authorization + disable.
        let enabled = query(&member_ctl, request(json!({
            "operation": "connectivity_transit_enable",
            "max_connections": 4,
            "max_bandwidth": "10MB/s",
            "max_bytes": "1GB",
            "max_duration": "30m"
        }))).await.unwrap();
        assert_eq!(enabled["transit"]["local_enabled"], true);
        // R188：还没有连接配置时按默认策略（任何成员设备可承担）。
        assert_eq!(enabled["transit"]["admin_authorized"], true);
        assert_eq!(enabled["transit"]["limits"]["max_connections"], 4);
        assert_eq!(enabled["transit"]["limits"]["max_bandwidth"], 10_000_000);
        assert_eq!(enabled["transit"]["limits"]["max_bytes"], 1_000_000_000);
        assert_eq!(enabled["transit"]["limits"]["max_duration_ms"], 1_800_000);

        // Admin policy authorizes `home` to serve transit.
        query(&admin_ctl, request(json!({
            "operation": "connectivity_transit_policy",
            "requests_allowed": true,
            "servers_mode": "listed",
            "servers_list": ["home"]
        }))).await.unwrap();
        let member_diag = query(&member_ctl, request(json!({"operation":"connectivity_doctor","node":null}))).await.unwrap();
        assert_eq!(member_diag["transit"]["admin_authorized"], true);

        let disabled = query(&member_ctl, request(json!({"operation":"connectivity_transit_disable"}))).await.unwrap();
        assert_eq!(disabled["transit"]["local_enabled"], false);

        // LAN Gateway toggle & ticket issuance.
        let gw_before = query(&admin_ctl, request(json!({"operation":"connectivity_gateway_status"}))).await.unwrap();
        assert_eq!(gw_before["enabled"], false);
        let gw_on = query(&admin_ctl, request(json!({"operation":"connectivity_gateway_set","on":true}))).await.unwrap();
        assert_eq!(gw_on["enabled"], true);
        assert!(!gw_on["ticket"].as_str().unwrap_or_default().is_empty());
        let gw_off = query(&admin_ctl, request(json!({"operation":"connectivity_gateway_set","on":false}))).await.unwrap();
        assert_eq!(gw_off["enabled"], false);

        // Negative input validation checks.
        assert_eq!(
            query(&admin_ctl, request(json!({
                "operation": "connectivity_relay_add",
                "url": "ftp://bad.example.com"
            }))).await.unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(
            query(&admin_ctl, request(json!({
                "operation": "connectivity_transit_enable",
                "max_connections": 2,
                "max_bandwidth": "not-a-rate"
            }))).await.unwrap_err().code,
            "invalid_input"
        );
        assert_eq!(
            query(&admin_ctl, request(json!({
                "operation": "connectivity_transit_policy",
                "servers_mode": "listed",
                "servers_list": []
            }))).await.unwrap_err().code,
            "invalid_input"
        );
    },
}

scenario! {
    name: native_management_lists_and_revokes_only_local_shares,
    covers: "R73, R93",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let port = w.serve("home", Service::Http("share management fixture".into())).await.to_string();
        w.cli_ok("home", &["publish", "web", "--port", &port, "--proto", "http"]).await;
        let created = w.cli_ok("home", &["share", "create", "--service", "web", "--ttl", "1h", "--max-uses", "2"]).await;
        let id = created["id"].as_str().unwrap();
        let owner = UnixCtl::new(&w.data_dir("home"), None);
        let other = UnixCtl::new(&w.data_dir("laptop"), None);
        assert_eq!(query(&other, Request::LocalShares {}).await.unwrap(), json!({"shares":[]}));
        let list = query(&owner, Request::LocalShares {}).await.unwrap();
        assert_eq!(list["shares"][0]["state"], "active");
        assert_eq!(list["shares"][0]["target"], "web");
        assert_eq!(list["shares"][0]["remaining_uses"], 2);
        assert!(list["shares"][0].get("url").is_none());
        assert!(list["shares"][0].get("token").is_none());
        let revoke = |confirmed| Request::LocalShareRevoke { id: id.into(), confirmed };
        assert!(query(&owner, revoke(false)).await.is_err());
        assert!(query(&other, revoke(true)).await.is_err());
        assert_eq!(query(&owner, revoke(true)).await.unwrap(), json!({"id":id,"revoked":true}));
        assert_eq!(query(&owner, Request::LocalShares {}).await.unwrap()["shares"][0]["state"], "revoked");
    }
}

scenario! {
    name: native_enrollment_grants_require_local_admin_and_stable_device_identity,
    covers: "R122, R121",
    nodes: ["admin", "phone"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("admin", &["phone"]).await;
        let admin = UnixCtl::new(&w.data_dir("admin"), None);
        let phone = UnixCtl::new(&w.data_dir("phone"), None);
        let list = query(&admin, Request::Devices {}).await.unwrap();
        let phone_id = list["devices"].as_array().unwrap().iter()
            .find(|row| row["name"] == "phone").unwrap()["id"].as_str().unwrap();
        let mutate = |confirmed, days| request(json!({
            "operation": "enrollment_grant_set", "device_id": phone_id, "days": days, "confirmed": confirmed
        }));
        let admin_id = list["devices"].as_array().unwrap().iter()
            .find(|row| row["name"] == "admin").unwrap()["id"].as_str().unwrap();
        let invalid_target = request(json!({
            "operation": "enrollment_grant_set", "device_id": admin_id, "days": 1, "confirmed": true
        }));
        assert!(query(&admin, invalid_target).await.is_err());
        assert!(query(&admin, mutate(false, Some(1))).await.is_err());
        assert!(query(&admin, mutate(true, Some(31))).await.is_err());
        assert!(query(&phone, mutate(true, Some(1))).await.is_err());
        assert!(query(&phone, Request::EnrollmentGrants {}).await.is_err());
        assert_eq!(query(&admin, Request::EnrollmentGrants {}).await.unwrap(), json!({"grants":[]}));
        let granted = query(&admin, mutate(true, Some(1))).await.unwrap();
        assert_eq!(granted["grants"][0]["device_id"], phone_id);
        assert!(granted["grants"][0]["expires_at"].as_u64().is_some());
        assert!(granted["grants"][0].get("secret").is_none());
        assert_eq!(query(&admin, mutate(true, None)).await.unwrap(), json!({"grants":[]}));
    }
}

scenario! {
    name: native_management_publishes_confirmed_loopback_service_without_overwriting,
    covers: "R37, R121, R300 F300-1 F300-3",
    nodes: ["home", "laptop"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("home", &["laptop"]).await;
        let port = w.serve("home", Service::Http("publish management fixture".into())).await;
        let owner = UnixCtl::new(&w.data_dir("home"), None);
        let publish = |port, protocol, confirmed| request(json!({
            "operation": "local_service_publish", "name": "local-web",
            "port": port, "protocol": protocol, "confirmed": confirmed
        }));
        let publish_host = |name: &str, host: &str, port: u16| request(json!({
            "operation": "local_service_publish", "name": name,
            "host": host, "port": port, "protocol": "tcp", "confirmed": true
        }));
        assert!(query(&owner, publish(port, "http", false)).await.is_err());
        assert!(query(&owner, publish(0, "http", true)).await.is_err());
        assert!(query(&owner, publish(port, "udp", true)).await.is_err());
        let list = || Request::Services { device: "home".into() };
        assert_eq!(query(&owner, list()).await.unwrap()["services"], json!([]));
        assert_eq!(query(&owner, publish(port, "http", true)).await.unwrap(), json!({"path":"home/local-web"}));
        assert!(query(&owner, publish(port, "tcp", true)).await.is_err());
        assert_eq!(query(&owner, list()).await.unwrap()["services"], json!([{"name":"local-web", "protocol":"http"}]));
        assert_eq!(query(&owner, Request::LocalShares {}).await.unwrap(), json!({"shares":[]}));

        let registrations = || Request::LocalServiceRegistrations {};
        let listing = query(&owner, registrations()).await.unwrap();
        let revision = listing["services"][0]["revision"].as_str().unwrap();
        let cancel = |revision: &str, confirmed| Request::LocalServiceRemove {
            name: "local-web".into(), revision: revision.into(), confirmed,
        };
        assert!(query(&owner, cancel(revision, false)).await.is_err());
        let peer = UnixCtl::new(&w.data_dir("laptop"), None);
        assert!(query(&peer, cancel(revision, true)).await.is_err());

        assert!(matches!(
            call(&owner, CtlRequest::Unpublish { name: "local-web".into() }).await.unwrap(),
            CtlResponse::Ok
        ));
        query(&owner, publish(port, "http", true)).await.unwrap();
        assert!(query(&owner, cancel(revision, true)).await.is_err());
        let current = query(&owner, registrations()).await.unwrap();
        let current = current["services"][0]["revision"].as_str().unwrap();
        assert_ne!(current, revision);
        assert_eq!(query(&owner, cancel(current, true)).await.unwrap(), json!({"name":"local-web", "removed":true}));
        assert_eq!(query(&owner, list()).await.unwrap()["services"], json!([]));

        // R300：默认回环、host:null 兼容、局域网私有 host 真正传给运行时并可由 V2 revision 撤销
        assert_eq!(query(&owner, publish_host("adb", "127.0.0.1", 15555)).await.unwrap(), json!({"path":"home/adb"}));
        assert_eq!(query(&owner, publish_host("adb-pair", "192.168.1.23", 37099)).await.unwrap(), json!({"path":"home/adb-pair"}));
        let v2 = query(&owner, Request::LocalServiceRegistrations {}).await.unwrap();
        let rows = v2["services"].as_array().unwrap();
        let pair = rows.iter().find(|row| row["name"] == "adb-pair").unwrap();
        assert_eq!(pair["host"], "192.168.1.23");
        let loopback = rows.iter().find(|row| row["name"] == "adb").unwrap();
        assert_eq!(loopback["host"], "127.0.0.1");
        // 旧运行时列表仍只列回环，且与 V2 revision 相同
        let old_rows = match call(&owner, CtlRequest::LocalServiceRegistrations).await.unwrap() {
            CtlResponse::LocalServiceRegistrations(rows) => rows,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(old_rows.len(), 1);
        assert_eq!(old_rows[0].name, "adb");
        assert_eq!(old_rows[0].revision.to_string(), loopback["revision"].as_str().unwrap());
        let pair_rev = pair["revision"].as_str().unwrap();
        assert_eq!(query(&owner, Request::LocalServiceRemove { name: "adb-pair".into(), revision: pair_rev.into(), confirmed: true }).await.unwrap(), json!({"name":"adb-pair", "removed":true}));
        let after = query(&owner, Request::LocalServiceRegistrations {}).await.unwrap();
        assert_eq!(after["services"].as_array().unwrap().len(), 1);
        // 负向：危险 host 固定文案、不产生记录
        for (host, needle) in [("169.254.169.254", "不能发布链路本地或云元数据地址"), ("0.0.0.0", "不能发布未指定地址"), ("8.8.8.8", "只能发布本机回环或局域网私有地址"), ("localhost", "目标主机须为 IPv4 或 IPv6 字面地址")] {
            let err = query(&owner, publish_host("evil", host, 80)).await.unwrap_err();
            assert_eq!(err.code, "invalid_input");
            assert!(err.message.contains(needle), "{host}: {}", err.message);
        }
        assert_eq!(query(&owner, Request::LocalServiceRegistrations {}).await.unwrap()["services"].as_array().unwrap().len(), 1);
    },
}

scenario! {
    name: unified_cli_activates_valid_snapshot_via_owner_and_survives_daemon_restart,
    covers: "R100, R107",
    nodes: ["laptop"],
    sim: (pending "requires the real daemon and a persistent filesystem"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &[]).await;
        let input = w.data_dir("laptop").join("unified-test.json");
        let invalid = w.data_dir("laptop").join("invalid-test.json");
        std::fs::write(&input, br#"{"rules":["DOMAIN,jp.test,JP","MATCH,REJECT"],"fixed_socks5":[{"group":"JP","address":"127.0.0.1:18081"}]}"#).unwrap();
        std::fs::write(&invalid, br#"{"rules":["MATCH,missing"],"fixed_socks5":[]}"#).unwrap();
        let input = input.to_str().unwrap();
        let invalid = invalid.to_str().unwrap();

        assert_eq!(w.cli_ok("laptop", &["route", "preview-unified", input]).await["dry_run"], true);
        assert_eq!(w.cli_ok("laptop", &["route", "unified-status"]).await["active"], false);
        let issued = w.cli_ok("laptop", &["agent", "issue", "--label", "route-reader", "--grant", "node.info@**", "--ttl", "1h"]).await;
        let credential = issued["credential"].as_str().unwrap();
        let denied = w.cli("laptop", &["--agent", credential, "route", "enable-unified", input, "--json"]).await;
        assert_eq!(denied.code, 105, "owner-only control: {}", denied.stderr);
        let activated = w.cli_ok("laptop", &["route", "enable-unified", input]).await;
        assert_eq!(activated["active"], true);
        assert_eq!(activated["rules"], 1);
        assert_eq!(activated["outbound_verified"], false);

        assert_ne!(w.cli("laptop", &["route", "enable-unified", invalid]).await.code, 0);
        w.restart("laptop", &["--local-only"]).await;
        assert_eq!(w.cli_ok("laptop", &["route", "unified-status"]).await["active"], true);
        let explicit = w.cli_ok("laptop", &["route", "explain", "jp.test:443"]).await;
        assert_eq!(explicit["unified"], true);
        assert_eq!(explicit["unified_rule"], 1);
        let fallback = w.cli_ok("laptop", &["route", "explain", "unmatched.test:443"]).await;
        assert_eq!(fallback["unified"], true);
        assert!(fallback["unified_rule"].is_null());
        assert_eq!(w.cli_ok("laptop", &["route", "disable-unified"]).await["active"], false);
        w.restart("laptop", &["--local-only"]).await;
        assert_eq!(w.cli_ok("laptop", &["route", "unified-status"]).await["active"], false);
    }
}

scenario! {
    name: native_unified_route_preview_matches_cli_without_enabling_anything,
    covers: "R100, R107",
    nodes: ["laptop"],
    sim: (pending "uses the native owner control socket"),
    real: yes,
    run: |w: World| async move {
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let status = || request(json!({"operation":"unified_route_status"}));
        let preview = |plan: serde_json::Value| request(json!({"operation":"unified_route_preview","plan":plan.to_string()}));
        assert_eq!(query(&ctl, status()).await.unwrap()["active"], false);
        let case = json!({"rules":["DOMAIN,example.test,JP","MATCH,REJECT"],
            "fixed_socks5":[{"group":"JP","address":"127.0.0.1:18081"}]});
        let result = query(&ctl, preview(case.clone())).await.unwrap();
        assert_eq!(result["dry_run"], true);
        assert_eq!(result["rule_count"], 1);
        assert_eq!(result["outlet_count"], 1);
        let apply = |plan: serde_json::Value, token: &str, confirmed| request(json!({
            "operation":"unified_route_apply","plan":plan.to_string(),"preview":token,"confirmed":confirmed}));
        let token = result["preview"].as_str().unwrap();
        assert!(query(&ctl, apply(case.clone(), token, false)).await.is_err());
        let mut changed = case.clone();
        changed["rules"][0] = json!("DOMAIN,different.test,JP");
        assert_eq!(query(&ctl, apply(changed, token, true)).await.unwrap_err().code, "preview_stale");
        w.cli_ok("laptop", &["route", "disable-unified"]).await;
        assert_eq!(query(&ctl, apply(case.clone(), token, true)).await.unwrap_err().code, "preview_stale");
        let fresh = query(&ctl, preview(case.clone())).await.unwrap();
        let mut bad = case.clone();
        bad["fixed_socks5"][0]["address"] = json!("0.0.0.0:1080");
        assert!(query(&ctl, preview(bad)).await.is_err());
        assert_eq!(query(&ctl, status()).await.unwrap()["active"], false);
        query(&ctl, apply(case, fresh["preview"].as_str().unwrap(), true)).await.unwrap();
        assert_eq!(query(&ctl, status()).await.unwrap()["active"], true);
    },
}

scenario! {
    name: native_management_reads_recovery_readiness_without_recovery_material,
    covers: "R144, R145, R163",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let member = UnixCtl::new(&w.data_dir("home"), None);
        assert_eq!(query(&member, Request::LocalRecoveryReadiness {}).await.unwrap(), json!({"readiness":null}));
        let admin = UnixCtl::new(&w.data_dir("laptop"), None);
        let got = query(&admin, Request::LocalRecoveryReadiness {}).await.unwrap();
        let record = got["readiness"].as_object().expect("local signing identity");
        assert_eq!(record.len(), 3);
        assert!(record.contains_key("state") && record.contains_key("generated_at") && record.contains_key("checked_at"));
    }
}

scenario! {
    name: native_dns_probe_distinguishes_missing_tun_from_an_actual_query,
    covers: "R105, R155",
    nodes: ["laptop"],
    sim: (pending "uses the native owner control socket"),
    real: yes,
    run: |w: World| async move {
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let probe = |domain: &str| Request::LocalDnsProbe { domain: domain.into() };
        assert!(query(&ctl, probe("https://ignored.test/path")).await.is_err());
        let response = query(&ctl, probe("Web.Home.Internal.")).await.unwrap();
        let probe = &response["probe"];
        assert_eq!(probe["name"], "web.home.internal");
        assert_eq!(probe["tun_enabled"], false);
        assert_eq!(probe["dns_rule"], "private_internal");
        assert_eq!(probe["route"], "service");
        assert_eq!(probe["a"]["rcode"], "servfail");
        assert_eq!(probe["aaaa"]["addrs"], json!([]));
    },
}

scenario! {
    name: native_dns_edits_refuse_stale_confirmation_and_duplicate_names,
    covers: "R105, R121",
    nodes: ["laptop"],
    sim: (pending "uses the native owner control socket"),
    real: yes,
    run: |w: World| async move {
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let preview = |change| request(json!({"operation":"dns_change_preview", "change":change}));
        let apply = |change, key: &str| request(json!({"operation":"dns_change_apply", "change":change, "preview":key}));
        let target = json!({"kind":"add","id":"block-test","domain":"tracker.test","action":"nxdomain"});
        let intervening = json!({"kind":"add","id":"separate","domain":"other.test","action":"nodata"});
        let reserved = json!({"kind":"add","id":"private","domain":"web.home.internal","action":"allow"});
        assert!(query(&ctl, preview(reserved)).await.is_err());

        let prior = query(&ctl, preview(target.clone())).await.unwrap();
        assert_eq!(query(&ctl, Request::DnsRules {}).await.unwrap()["rules"], json!([]));
        let other = query(&ctl, preview(intervening.clone())).await.unwrap();
        query(&ctl, apply(intervening, other["preview"].as_str().unwrap())).await.unwrap();
        assert_eq!(query(&ctl, apply(target.clone(), prior["preview"].as_str().unwrap())).await.unwrap_err().code, "preview_stale");

        let fresh = query(&ctl, preview(target.clone())).await.unwrap();
        query(&ctl, apply(target.clone(), fresh["preview"].as_str().unwrap())).await.unwrap();
        assert!(query(&ctl, preview(target)).await.is_err());
        let explained = query(&ctl, Request::DnsExplain { domain: "tracker.test".into() }).await.unwrap();
        assert_eq!(explained["result"]["BlockedNxdomain"]["rule_id"], "block-test");
        let remove = json!({"kind":"remove","id":"block-test"});
        let seen = query(&ctl, preview(remove.clone())).await.unwrap();
        query(&ctl, apply(remove, seen["preview"].as_str().unwrap())).await.unwrap();
        assert_eq!(query(&ctl, Request::DnsRules {}).await.unwrap()["rules"].as_array().unwrap().len(), 1);
        let rewrite = |address: &str, ttl: u32| json!({"kind":"add","id":"rewrite-dev","domain":"dev.example.test",
            "action":"override","address":address,"ttl":ttl});
        assert!(query(&ctl, preview(rewrite("1.2.3.4:80", 30))).await.is_err());
        assert!(query(&ctl, preview(rewrite("ff02::1", 30))).await.is_err());
        assert!(query(&ctl, preview(rewrite("2001:db8::10", 0))).await.is_err());
        let change = rewrite("2001:db8::10", 30);
        let proof = query(&ctl, preview(change.clone())).await.unwrap();
        assert_eq!(proof["action"]["Override"], json!({"ips":["2001:db8::10"],"ttl":30}));
        query(&ctl, apply(change, proof["preview"].as_str().unwrap())).await.unwrap();
        let debug = query(&ctl, Request::DnsExplain { domain: "dev.example.test".into() }).await.unwrap();
        assert_eq!(debug["result"]["Overridden"]["ips"], json!(["2001:db8::10"]));
    },
}

scenario! {
    name: native_http_debug_preview_matches_without_returning_mock_body,
    covers: "R109",
    nodes: ["laptop"],
    sim: (pending "uses the native owner control socket"),
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["http", "add", "--id", "test-mock", "--domain-exact",
            "api.example.test", "--path", "/v1/", "--mock-json", "FIXTURE_SECRET", "--status", "201"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let list = query(&ctl, request(json!({"operation":"http_debug_rules"}))).await.unwrap();
        assert!(!list.to_string().contains("FIXTURE_SECRET"));
        let preview = |path: &str| request(json!({"operation":"http_debug_preview","host":"API.example.test","path":path}));
        let match_result = query(&ctl, preview("/v1/item")).await.unwrap();
        assert_eq!(match_result["match"]["id"], "test-mock");
        assert_eq!(match_result["match"]["status"], 201);
        assert!(!match_result.to_string().contains("FIXTURE_SECRET"));
        assert!(query(&ctl, preview("/v2/item")).await.unwrap()["match"].is_null());
        assert!(query(&ctl, preview("/v1/item?token=no")).await.is_err());
    },
}

scenario! {
    name: native_http_fault_changes_are_confirmed_scoped_and_atomic,
    covers: "R109",
    nodes: ["laptop"],
    sim: (pending "uses the native owner control socket"),
    real: yes,
    run: |w: World| async move {
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let preview = |draft| request(json!({"operation":"http_fault_preview","draft":draft}));
        let apply = |draft, key: &str| request(json!({"operation":"http_fault_apply","draft":draft,"preview":key}));
        let fault = |id: &str, host: &str| json!({"kind":"add","id":id,"host":host,"path":"/v1/","status":503});
        // The real fixture currently observes the socket pathname, which may
        // precede listen/accept. Establish readiness with a read-only RPC, not
        // by retrying the actual preview/apply operations under test.
        let ready = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match query(&ctl, request(json!({"operation":"http_debug_rules"}))).await {
                    Ok(value) => break Ok(value),
                    Err(err) if err.code == "daemon_unreachable" => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    Err(err) => break Err(err),
                }
            }
        }).await;
        let ready = match ready {
            Ok(Ok(value)) => value,
            other => panic!("owner HTTP rules fixture not ready: {other:?}; daemon log:\n{}", w.daemon_log("laptop")),
        };
        assert_eq!(ready["rules"], json!([]));
        // A transport failure must not satisfy the negative policy assertion.
        assert_eq!(query(&ctl, preview(fault("unsafe", "example.com"))).await.unwrap_err().code, "invalid_input");
        let first = fault("first", "example.test");
        let candidate = query(&ctl, preview(first.clone())).await.unwrap();
        assert_eq!(query(&ctl, request(json!({"operation":"http_debug_rules"}))).await.unwrap()["rules"], json!([]));
        let second = fault("second", "other.test");
        let other = query(&ctl, preview(second.clone())).await.unwrap();
        query(&ctl, apply(second, other["preview"].as_str().unwrap())).await.unwrap();
        assert_eq!(query(&ctl, apply(first.clone(), candidate["preview"].as_str().unwrap())).await.unwrap_err().code, "preview_stale");
        let fresh = query(&ctl, preview(first.clone())).await.unwrap();
        query(&ctl, apply(first.clone(), fresh["preview"].as_str().unwrap())).await.unwrap();
        assert!(query(&ctl, preview(first)).await.is_err());
        let remove = json!({"kind":"remove","id":"first"});
        let deletion = query(&ctl, preview(remove.clone())).await.unwrap();
        query(&ctl, apply(remove, deletion["preview"].as_str().unwrap())).await.unwrap();
        assert_eq!(query(&ctl, request(json!({"operation":"http_debug_rules"}))).await.unwrap()["rules"].as_array().unwrap()[0]["id"], "second");
    },
}

scenario! {
    name: management_route_preview_reports_app_matches_and_preserves_hard_rules,
    covers: "R150, R151",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter uses the operating-system owner endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let body = json!({"match_kind":"domain_exact","value":"cross.test","action":{"kind":"direct"}});
        let app = "browser.service"; // 本机（Linux 测试机）只接受受管服务；Android 包名会被拒绝
        let preview = query(&ctl, request(json!({"operation":"app_rule_preview","app":app,"rule":body}))).await.unwrap();
        query(&ctl, request(json!({"operation":"app_rule_apply","app":app,"rule":body,"preview":preview["preview"]}))).await.unwrap();
        let with_app = |target| request(json!({"operation":"route_preview","target":target,"app":app}));
        let observed = query(&ctl, with_app("cross.test:443")).await.unwrap();
        assert_eq!(observed["source"], "predicted");
        assert_eq!(observed["layer"], "app_domain");
        assert_eq!(observed["explanation"]["AppDomain"]["rule"]["outbound"], "Direct");
        assert_eq!(observed["explanation"]["AppDomain"]["captured"], false);
        let global = query(&ctl, request(json!({"operation":"route_preview","target":"cross.test:443"}))).await.unwrap();
        assert_eq!(global["layer"], "global");

        w.cli_ok("laptop", &["route", "add", "--domain-exact", "cross.test", "--reject"]).await;
        let blocked = query(&ctl, with_app("cross.test:443")).await.unwrap();
        assert_eq!(blocked["layer"], "hard");
        assert_eq!(blocked["explanation"]["Rule"]["rule"]["outbound"], "Reject");
        let internal = query(&ctl, with_app("web.home.internal:80")).await.unwrap();
        assert_eq!(internal["layer"], "hard");
        assert_eq!(internal["explanation"]["Service"]["device"], "home");
        let invalid = request(json!({"operation":"route_preview","target":"cross.test:443","app":"bad name"}));
        assert_eq!(query(&ctl, invalid).await.unwrap_err().code, "invalid_input");
    }
}
