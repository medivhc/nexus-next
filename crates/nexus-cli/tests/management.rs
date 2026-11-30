//! The native management adapter uses the same owner endpoint as the CLI.

use nexus_cli::management::{open_desktop_service, query, Request};
use nexus_cli::UnixCtl;
use nexus_testkit::{scenario, Service, World};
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
        let native = query(&ctl, Request::Devices).await.unwrap();
        let cli = w.cli_ok("laptop", &["ls"]).await;
        for device in native["devices"].as_array().unwrap() {
            let cli_device = cli["devices"].as_array().unwrap().iter()
                .find(|row| row["name"] == device["name"]).expect("same device in CLI");
            assert_eq!(device["online"], cli_device["online"]);
        }
        let services = query(&ctl, request(json!({"operation":"services","device":"home"}))).await.unwrap();
        assert_eq!(services["services"][0], json!({"name":"test","protocol":"tcp"}));
        assert!(!services.to_string().contains("test-secret"));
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
        let routes = query(&ctl, Request::Routes).await.unwrap();
        assert!(routes["rules"].as_array().unwrap().is_empty());
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "other.test", "--direct"]).await;
        let stale = request(json!({"operation":"rule_apply","rule":rule,"preview":preview["preview"]}));
        assert_eq!(query(&ctl, stale).await.unwrap_err().code, "preview_stale");
        let preview = query(&ctl, request(json!({"operation":"rule_preview","rule":rule}))).await.unwrap();
        let current = request(json!({"operation":"rule_apply","rule":rule,"preview":preview["preview"]}));
        assert_eq!(query(&ctl, current).await.unwrap()["total"], 2);
        query(&ctl, Request::RuleRollback).await.unwrap();
        let routes = query(&ctl, Request::Routes).await.unwrap();
        assert_eq!(routes["rules"].as_array().unwrap().len(), 1);
        assert!(!routes.to_string().contains("proof.test"));

        drop(ctl);
        // Disconnecting the management client cannot stop the independently running daemon.
        assert_eq!(w.cli_ok("laptop", &["status"]).await["online"], true);
    },
}
