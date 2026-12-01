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
    covers: "R121",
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

        drop(ctl);
        // Disconnecting the management client cannot stop the independently running daemon.
        assert_eq!(w.cli_ok("laptop", &["status"]).await["online"], true);
    },
}
