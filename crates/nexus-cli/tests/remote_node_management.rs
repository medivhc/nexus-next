//! Drive node management through the same CLI and transfer paths as a user.

use nexus_cli::{Output, EXIT_DENIED, EXIT_INTERNAL, EXIT_UNREACHABLE, EXIT_USAGE};
use nexus_net_core::route::{Matcher, Outbound, Rule};
use nexus_testkit::{scenario, ProxyError, Service, World};
use nexus_wire::management::PolicyConfig;
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const MANAGER: &str = "manager";
const TARGET: &str = "managed";
const FIRST_OP: &str = "01010101010101010101010101010101";
const SECOND_OP: &str = "02020202020202020202020202020202";
const THIRD_OP: &str = "03030303030303030303030303030303";

struct PolicyFiles(PathBuf);

impl PolicyFiles {
    fn new(w: &World, scenario: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            // Simulation compares full traces, which include file arguments.
            let instance = if w.is_sim() { 0 } else { NEXT.fetch_add(1, Ordering::Relaxed) + 1 };
            let path = std::env::temp_dir().join(format!(
                "nexus-managed-e2e-{}-{scenario}-{instance}",
                std::process::id(),
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if !w.is_sim() && error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to create policy fixture: {error}"),
            }
        }
    }

    fn write(&self, name: &str, data: &impl Serialize) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, serde_json::to_vec_pretty(data).unwrap()).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

impl Drop for PolicyFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn grant_all(w: &World) {
    w.cli_ok(
        TARGET,
        &[
            "manage",
            "grant",
            MANAGER,
            "--scope",
            "read-state",
            "--scope",
            "read-diagnostics",
            "--scope",
            "probe",
            "--scope",
            "read-policy",
            "--scope",
            "write-policy",
        ],
    )
    .await;
}

async fn policy(w: &World) -> Value {
    w.cli_ok(MANAGER, &["manage", "policy", TARGET]).await["policy"].clone()
}

fn revision(policy: &Value) -> u64 {
    policy["active_revision"]
        .as_u64()
        .expect("policy has an effective revision")
}

async fn preview(w: &World, path: &str, revision: u64) -> Value {
    let base = revision.to_string();
    let response = w
        .cli_ok(
            MANAGER,
            &[
                "manage",
                "preview",
                TARGET,
                path,
                "--expected-revision",
                &base,
            ],
        )
        .await;
    assert_eq!(
        response["preview"]["expected_revision"], revision,
        "{response}"
    );
    response
}

async fn apply(w: &World, candidate: &str, preview: &str, operation: &str, queued: bool) -> Value {
    let mut args = vec![
        "manage",
        "apply",
        TARGET,
        candidate,
        "--preview",
        preview,
        "--operation-id",
        operation,
    ];
    if queued {
        args.push("--queue");
    }
    w.cli_ok(MANAGER, &args).await["operation"].clone()
}

fn assert_refused(output: &Output) {
    if output.code == 0 {
        let response: Value =
            serde_json::from_str(&output.stdout).expect("a refusal is structured");
        assert_eq!(response["operation"]["status"], "rejected", "{response}");
        assert!(response["operation"]["error"].is_object(), "{response}");
    } else {
        assert_ne!(output.code, EXIT_USAGE, "{}", output.stderr);
        assert_ne!(output.code, EXIT_INTERNAL, "{}", output.stderr);
        assert!(
            !output.stderr.is_empty(),
            "a refusal should explain the error"
        );
    }
}

fn one_route(ip: &str, outbound: Outbound) -> PolicyConfig {
    PolicyConfig {
        routes: vec![Rule {
            matcher: Matcher::parse_cidr(&format!("{ip}/32")).unwrap(),
            outbound,
        }],
        ..PolicyConfig::default()
    }
}

fn allowed_exit_requests(audit: &Value) -> usize {
    audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["capability"] == "net.exit" && event["outcome"] == "allow")
        .count()
}

scenario! {
    name: diagnostic_permissions_are_independent_and_probes_are_explicit,
    covers: "R124",
    nodes: ["manager", "managed", "ordinary"],
    real: yes,
    run: |w: World| async move {
        w.network(MANAGER, &[TARGET, "ordinary"]).await;
        let port = w.serve(TARGET, Service::Http("private response body".into())).await.to_string();
        w.cli_ok(TARGET, &["publish", "web", "--port", &port, "--proto", "http"]).await;
        w.cli_ok(TARGET, &["service", "health-check", "web", "--http-path", "/health"]).await;
        let current = w.cli_ok(TARGET, &["service", "health", "managed/web"]).await;
        assert!(current["ttfb_ms"].is_null(), "{current}");

        let denied = w.cli("ordinary", &["manage", "capabilities", TARGET, "--json"]).await;
        assert_eq!(denied.code, EXIT_DENIED, "{}", denied.stderr);
        w.cli_ok(TARGET, &["manage", "grant", MANAGER, "--scope", "read-state"]).await;
        let features = w.cli_ok(MANAGER, &["manage", "capabilities", TARGET]).await;
        assert_eq!(features["capabilities"]["schema_version"], 1, "{features}");
        assert!(features["capabilities"]["active_revision"].is_u64(), "{features}");
        let summary = w.cli_ok(MANAGER, &["manage", "state", TARGET, "--view", "summary"]).await;
        assert_eq!(summary["state"]["summary"]["info"]["name"], TARGET, "{summary}");
        let network = w.cli_ok(MANAGER, &["manage", "state", TARGET, "--view", "network"]).await;
        assert!(network["state"]["network"]["observed_at"].is_u64(), "{network}");
        assert!(network["state"]["network"]["links"].is_array(), "{network}");
        for args in [
            vec!["manage", "events", TARGET, "--json"],
            vec!["manage", "state", TARGET, "--view", "applications", "--json"],
            vec!["manage", "probe", TARGET, "web", "--json"],
            vec!["manage", "policy", TARGET, "--json"],
        ] {
            let denied = w.cli(MANAGER, &args).await;
            assert_eq!(denied.code, EXIT_DENIED, "{args:?}: {}", denied.stderr);
        }
        assert!(w.cli_ok(TARGET, &["service", "health", "managed/web"]).await["ttfb_ms"].is_null());

        grant_all(&w).await;
        let probe = w.cli_ok(MANAGER, &["manage", "probe", TARGET, "web"]).await;
        let sample = &probe["probe"];
        assert_eq!(sample["state"], "observed", "{probe}");
        assert_eq!(sample["probe_type"], "http_head", "{probe}");
        assert_eq!(sample["reachable"], true, "{probe}");
        assert!(sample["connect_ms"].is_number() && sample["ttfb_ms"].is_number(), "{probe}");
        assert!(sample["observed_at"].is_number(), "{probe}");
        assert!(!probe.to_string().contains("private response body"), "{probe}");

        let events = w.cli_ok(MANAGER, &["manage", "events", TARGET]).await;
        let marker = events["events"]["next_cursor"].as_str().unwrap();
        assert!(events["events"]["items"].is_array(), "{events}");
        let (_, sequence) = marker.split_once(':').unwrap();
        let sequence = sequence.parse::<u64>().unwrap();
        let tail = w.cli_ok(MANAGER, &["manage", "events", TARGET, "--cursor", marker]).await;
        assert_eq!(tail["events"]["gap"], false, "{tail}");
        assert!(tail["events"]["items"].as_array().unwrap().iter().all(|event| event["sequence"].as_u64().unwrap() > sequence), "{tail}");

        w.cli_ok(TARGET, &["manage", "revoke", MANAGER]).await;
        let denied = w.cli(MANAGER, &["manage", "events", TARGET, "--cursor", marker, "--json"]).await;
        assert_eq!(denied.code, EXIT_DENIED, "{}", denied.stderr);
        let baseline = w.cli_ok(MANAGER, &["status", TARGET]).await;
        assert_eq!(baseline["online"], true, "{baseline}");
    },
}

scenario! {
    name: verified_policy_changes_actual_egress_and_preserves_failed_revisions,
    covers: "R124, R125",
    nodes: ["manager", "managed", "jp", "us"],
    real: yes,
    run: |w: World| async move {
        w.network(MANAGER, &[TARGET, "jp", "us"]).await;
        grant_all(&w).await;
        w.cli_ok("jp", &["exit", "on"]).await;
        w.cli_ok("us", &["exit", "on"]).await;
        let (ip, port) = w.serve_public_on(&[TARGET, "jp", "us"], Service::Http("egress acceptance fixture".into())).await;
        let initial = policy(&w).await;
        let base = revision(&initial);
        let files = PolicyFiles::new(&w, "active");
        let jp = files.write("jp.json", &one_route(&ip, Outbound::Exit("jp".into())));
        let us = files.write("us.json", &one_route(&ip, Outbound::Exit("us".into())));
        let preview_jp = files.write("preview-jp.json", &preview(&w, &jp, base).await);

        w.cli_ok("us", &[
            "manage", "grant", MANAGER, "--scope", "write-policy", "--scope", "read-policy",
        ]).await;
        let wrong_target = w.cli(MANAGER, &[
            "manage", "apply", "us", &jp, "--preview", &preview_jp, "--operation-id", THIRD_OP, "--json",
        ]).await;
        assert_refused(&wrong_target);
        let us_policy = w.cli_ok(MANAGER, &["manage", "policy", "us"]).await;
        assert_eq!(us_policy["policy"]["config"]["routes"], serde_json::json!([]), "{us_policy}");

        let changed = w.cli(MANAGER, &[
            "manage", "apply", TARGET, &us, "--preview", &preview_jp, "--operation-id", THIRD_OP, "--json",
        ]).await;
        assert_refused(&changed);
        assert_eq!(policy(&w).await, initial);

        let operation = apply(&w, &jp, &preview_jp, FIRST_OP, false).await;
        assert_eq!(operation["status"], "applied", "{operation}");
        assert_eq!(operation["active_revision"], base + 1, "{operation}");
        let replay = apply(&w, &jp, &preview_jp, FIRST_OP, false).await;
        assert_eq!(replay, operation, "same operation must be idempotent");
        assert_eq!(revision(&policy(&w).await), base + 1);

        assert_eq!(w.proxy(TARGET).socks5_http_get(&ip, port, "/").await.as_deref(), Ok("egress acceptance fixture"));
        assert!(allowed_exit_requests(&w.cli_ok("jp", &["audit"]).await) > 0);
        assert_eq!(allowed_exit_requests(&w.cli_ok("us", &["audit"]).await), 0);
        let flow_response = w.cli_ok(MANAGER, &["manage", "state", TARGET, "--view", "flows"]).await;
        let flows = flow_response["state"]["flows"]["flows"].as_array().expect("real flow observations");
        assert!(flows.iter().any(|flow| flow["exit_device"] == "jp" && flow["outcome"] == "established"), "{flow_response}");
        assert!(!flow_response.to_string().contains(&ip), "raw destination must stay local: {flow_response}");

        let events = w.cli_ok(MANAGER, &["manage", "events", TARGET]).await;
        assert!(events["events"]["items"].as_array().unwrap().iter().any(|event| {
            event["operation_id"] == operation["operation_id"] && event["active_revision"] == base + 1
        }), "policy event must correlate with receipt: {events}");

        let old_preview = files.write("preview-us.json", &preview(&w, &us, base + 1).await);
        w.cli_ok(TARGET, &["route", "add", "--domain", "blocked.example", "--reject"]).await;
        let after_local_edit = policy(&w).await;
        assert_eq!(revision(&after_local_edit), base + 2);
        let stale = w.cli(MANAGER, &[
            "manage", "apply", TARGET, &us, "--preview", &old_preview, "--operation-id", SECOND_OP, "--json",
        ]).await;
        assert_refused(&stale);
        assert_eq!(policy(&w).await, after_local_edit);

        let reject = files.write("reject.json", &one_route(&ip, Outbound::Reject));
        let prepared = preview(&w, &reject, base + 2).await;
        assert_eq!(prepared["preview"]["closes_disallowed_flows"], true, "{prepared}");
        let reject_preview = files.write("preview-reject.json", &prepared);
        let blocked = apply(&w, &reject, &reject_preview, "04040404040404040404040404040404", false).await;
        assert_eq!(blocked["status"], "applied", "{blocked}");
        assert_eq!(w.proxy(TARGET).socks5_http_get(&ip, port, "/").await, Err(ProxyError::Socks5(2)));
        let previous = w.cli_ok(MANAGER, &["manage", "policy", TARGET, "--previous"]).await;
        assert_eq!(previous["policy"]["config"], after_local_edit["config"], "{previous}");
        let rollback = files.write("rollback.json", &previous["policy"]["config"]);
        let rollback_preview = files.write("preview-rollback.json", &preview(&w, &rollback, base + 3).await);
        let restored = apply(&w, &rollback, &rollback_preview, "05050505050505050505050505050505", false).await;
        assert_eq!(restored["active_revision"], base + 4, "{restored}");
        assert_eq!(policy(&w).await["config"], after_local_edit["config"]);
        assert_eq!(w.proxy(TARGET).socks5_http_get(&ip, port, "/").await.as_deref(), Ok("egress acceptance fixture"));

        if w.is_real() {
            w.restart(TARGET, &["--local-only"]).await;
            // The new control socket is ready before peers have replaced the old
            // transport connection and learned the new listening address.
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            let restored = loop {
                let reply = w.cli(MANAGER, &["manage", "policy", TARGET, "--json"]).await;
                if reply.code == 0 {
                    break serde_json::from_str::<Value>(&reply.stdout).unwrap();
                }
                assert_eq!(reply.code, EXIT_UNREACHABLE, "{}", reply.stderr);
                assert!(std::time::Instant::now() < deadline, "target did not reconnect: {}", reply.stderr);
                w.run_for(Duration::from_millis(100)).await;
            };
            assert_eq!(revision(&restored["policy"]), base + 4, "restart lost the effective policy");
            let receipt = w.cli_ok(MANAGER, &["manage", "operation", TARGET, FIRST_OP]).await;
            assert_eq!(receipt["operation"], operation, "historical receipt must survive restart");
        }
    },
}

scenario! {
    name: a_preflighted_offline_publication_applies_after_reconnect,
    covers: "R125",
    nodes: ["manager", "managed"],
    real: yes,
    run: |w: World| async move {
        let relay = if w.is_real() {
            let mut config = iroh_relay::server::ServerConfig::default();
            config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
            Some(iroh_relay::server::Server::spawn(config).await.unwrap())
        } else {
            None
        };
        let relay_url = relay.as_ref().map(|server| format!("http://{}", server.http_addr().unwrap()));
        let relay_args = relay_url.as_deref().map(|url| ["--relay", url, "--no-discovery", "--relay-only"]);
        if let Some(args) = &relay_args {
            // Both processes are replaced in this test. The relay gives them a
            // durable address while their direct listening ports change.
            w.restart(MANAGER, args).await;
            w.restart(TARGET, args).await;
        }
        w.network(MANAGER, &[TARGET]).await;
        grant_all(&w).await;
        let initial = policy(&w).await;
        let base = revision(&initial);
        let files = PolicyFiles::new(&w, "offline");
        let candidate = files.write("queued.json", &one_route("198.51.100.17", Outbound::Reject));
        let preview_file = files.write("preview.json", &preview(&w, &candidate, base).await);
        w.take_offline(TARGET);
        let receipt = apply(&w, &candidate, &preview_file, FIRST_OP, true).await;
        assert_eq!(receipt["status"], "queued", "{receipt}");
        if let Some(args) = &relay_args {
            w.restart(MANAGER, args).await;
            let saved = w.cli_ok(MANAGER, &["manage", "operation", TARGET, FIRST_OP]).await;
            assert_eq!(saved["operation"], receipt, "restart lost the queued publication");
            w.restart(TARGET, args).await;
        } else {
            w.bring_online(TARGET);
        }
        let mut applied = false;
        for _ in 0..40 {
            w.run_for(Duration::from_millis(500)).await;
            let output = w.cli(MANAGER, &["manage", "operation", TARGET, FIRST_OP, "--json"]).await;
            if output.code == 0 {
                let response: Value = serde_json::from_str(&output.stdout).unwrap();
                let operation = &response["operation"];
                assert_ne!(operation["status"], "rejected", "{operation}");
                if operation["status"] == "applied" {
                    assert_eq!(operation["active_revision"], base + 1, "{operation}");
                    applied = true;
                    break;
                }
            }
        }
        assert!(applied, "the reconnected device did not acknowledge the queued policy");
        assert_eq!(revision(&policy(&w).await), base + 1);
    },
}
