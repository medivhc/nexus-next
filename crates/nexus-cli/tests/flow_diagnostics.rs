//! Actual routing observations are captured from the connection, not from a later rule lookup.

use nexus_cli::EXIT_NOT_FOUND;
use nexus_testkit::{scenario, ProxyError, Service, World};

scenario! {
    name: flow_diagnostics_keep_original_rule_and_observed_exit,
    covers: "R120",
    nodes: ["laptop", "jp", "us"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["jp", "us"]).await;
        w.cli_ok("jp", &["exit", "on"]).await;
        w.cli_ok("us", &["exit", "on"]).await;
        w.cli_ok("laptop", &["exit", "tag", "jp", "--region", "JP"]).await;
        w.cli_ok("laptop", &["exit", "tag", "us", "--region", "US"]).await;
        w.cli_ok("laptop", &["exit", "policy", "set", "pin", "--fixed", "jp", "--region", "JP"]).await;
        let (ip, port) = w.serve_public_on(&["laptop", "jp", "us"], Service::Http("fixture".into())).await;
        let cidr = format!("{ip}/32");
        let target = format!("{ip}:{port}");
        w.cli_ok("laptop", &["route", "add", "--cidr", &cidr, "--policy", "pin"]).await;
        let prediction = w.cli_ok("laptop", &["route", "explain", &target]).await;
        assert_eq!(prediction["rule"], 1, "{prediction}");
        assert_eq!(prediction["source"], "prediction", "{prediction}");

        let proxy = w.proxy("laptop");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await.as_deref(), Ok("fixture"));
        let evidence = w.cli_ok("laptop", &["flow", "decisions", "--limit", "1"]).await;
        assert_eq!(evidence["source"], "observed", "{evidence}");
        let flow = &evidence["flows"][0];
        assert_eq!(flow["matched_rule_id"], prediction["rule"], "{flow}");
        assert_eq!(flow["matched_rule_kind"], "cidr", "{flow}");
        assert_eq!(flow["exit_device"], "jp", "{flow}");
        assert!(flow["exit_identity"].as_str().is_some_and(|s| s.len() == 64), "{flow}");
        assert!(matches!(flow["path_kind"].as_str(), Some("direct" | "relay")), "{flow}");
        assert_eq!(flow["path_scope"], "overlay", "{flow}");
        assert_eq!(flow["outcome"], "established", "{flow}");
        assert!(!flow.to_string().contains(&ip), "raw destination: {flow}");
        let id = flow["flow_id"].as_u64().unwrap().to_string();
        let audit = w.cli_ok("jp", &["audit"]).await;
        assert!(audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "net.exit" && e["outcome"] == "allow"), "{audit}");

        w.take_offline("jp");
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await, Err(ProxyError::Socks5(4)));
        let denied = w.cli_ok("laptop", &["flow", "decisions", "--limit", "1"]).await;
        let failure = &denied["flows"][0];
        assert_eq!(failure["matched_rule_id"], 1, "{failure}");
        assert_eq!(failure["decision"], "exit_policy", "{failure}");
        assert_eq!(failure["outcome"], "blocked", "{failure}");
        assert_eq!(failure["error_code"], "exit_policy_blocked", "{failure}");
        assert!(failure["decision_detail"].as_str().unwrap().contains("阻断"), "{failure}");
        assert!(failure["path_kind"].is_null(), "{failure}");
        let us_audit = w.cli_ok("us", &["audit"]).await;
        assert!(!us_audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "net.exit" && e["outcome"] == "allow"), "{us_audit}");

        w.cli_ok("laptop", &["route", "rm", "1"]).await;
        w.cli_ok("laptop", &["route", "add", "--cidr", &cidr, "--reject"]).await;
        assert_eq!(proxy.socks5_http_get(&ip, port, "/").await, Err(ProxyError::Socks5(2)));
        let rejected = w.cli_ok("laptop", &["flow", "decisions", "--limit", "1"]).await;
        assert_ne!(rejected["flows"][0]["policy_version"], flow["policy_version"], "{rejected}");
        assert_eq!(rejected["flows"][0]["decision_reason"], "matched_rule", "{rejected}");
        assert_eq!(rejected["flows"][0]["decision"], "reject", "{rejected}");
        assert_eq!(rejected["flows"][0]["error_code"], "rule_rejected", "{rejected}");
        let historic = w.cli_ok("laptop", &["flow", "show", &id]).await;
        assert_eq!(&historic["flows"][0], flow, "{historic}");
        let text = w.cli("laptop", &["flow", "show", &id]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("第 1 条规则") && text.stdout.contains("出口身份"), "{}", text.stdout);
    },
}

scenario! {
    name: uncredentialed_owner_only_flow_observations,
    covers: "R120",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.cli_ok("laptop", &["init", "--skip-recovery-check", "--name", "laptop"]).await;
        let (ip, port) = w.serve_public_on(&["laptop"], Service::Http("fixture".into())).await;
        assert_eq!(w.proxy("laptop").socks5_http_get(&ip, port, "/").await.as_deref(), Ok("fixture"));
        let listing = w.cli_ok("laptop", &["flow", "decisions"]).await;
        let flow = &listing["flows"][0];
        assert_eq!(flow["decision_reason"], "no_matching_rule", "{flow}");
        assert_eq!(flow["decision"], "direct", "{flow}");
        assert_eq!(flow["path_scope"], "target", "{flow}");
        assert!(flow["matched_rule_id"].is_null(), "{flow}");
        assert!(flow["exit_identity"].is_null(), "{flow}");

        let issued = w.cli_ok("laptop", &["agent", "issue", "--label", "reader", "--ttl", "1h", "--grant", "node.info@laptop"]).await;
        let credential = issued["credential"].as_str().unwrap();
        assert_eq!(w.cli("laptop", &["--agent", credential, "flow", "decisions"]).await.code, 105);
        assert_eq!(w.cli("laptop", &["--agent", credential, "flow", "show", "1"]).await.code, 105);
        assert_eq!(w.cli("laptop", &["flow", "show", "1000"]).await.code, EXIT_NOT_FOUND);
    },
}
