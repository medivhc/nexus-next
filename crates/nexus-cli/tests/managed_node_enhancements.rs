//! 远程管理增强（R152–R154）：按用户的命令行走完整路径。

use nexus_cli::{EXIT_DENIED, EXIT_INVALID_INPUT, EXIT_INVALID_STATE};
use nexus_testkit::{scenario, World};
use serde_json::Value;

const MANAGER: &str = "manager";
const TARGET: &str = "managed";

async fn grant(w: &World, scopes: &[&str]) {
    let mut args = vec!["manage", "grant", MANAGER];
    for s in scopes {
        args.push("--scope");
        args.push(s);
    }
    w.cli_ok(TARGET, &args).await;
}

async fn revision(w: &World) -> u64 {
    w.cli_ok(MANAGER, &["manage", "policy", TARGET]).await["policy"]["active_revision"].as_u64().unwrap()
}

async fn routes(w: &World) -> Value {
    w.cli_ok(MANAGER, &["manage", "policy", TARGET]).await["policy"]["config"]["routes"].clone()
}

scenario! {
    name: quick_rule_edits_preview_commit_and_roll_back,
    covers: "R152, R153",
    nodes: ["manager", "managed", "jp"],
    real: yes,
    run: |w: World| async move {
        w.network(MANAGER, &[TARGET, "jp"]).await;
        w.cli_ok("jp", &["exit", "on"]).await;

        // 没有授权：只读也不行，提交更不行。
        let denied = w.cli(MANAGER, &["manage", "rule", "ls", TARGET, "--json"]).await;
        assert_eq!(denied.code, EXIT_DENIED, "{}", denied.stderr);
        grant(&w, &["read-policy"]).await;
        let denied = w.cli(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "blocked.example", "--reject", "--yes", "--json"]).await;
        assert_eq!(denied.code, EXIT_DENIED, "{}", denied.stderr);
        grant(&w, &["read-policy", "write-policy"]).await;

        let status = w.cli_ok(TARGET, &["manage", "status"]).await;
        assert_eq!(status["policy_status"]["source"]["kind"], "default", "{status}");

        let listed = w.cli_ok(MANAGER, &["manage", "rule", "ls", TARGET]).await;
        let base = listed["active_revision"].as_u64().unwrap();
        assert_eq!(listed["rules"], serde_json::json!([]), "{listed}");

        // 预览：给人看差异和下一步，不提交。
        let text = w.cli(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "blocked.example", "--reject"]).await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(text.stdout.contains("+  1  blocked.example"), "{}", text.stdout);
        assert!(text.stdout.contains(&format!("--yes --expect-revision {base}")), "{}", text.stdout);
        let preview = w.cli_ok(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "blocked.example", "--reject"]).await;
        assert_eq!(preview["committed"], false, "{preview}");
        assert_eq!(preview["changes"][0]["op"], "add", "{preview}");
        assert_eq!(preview["activation"], "hot_update", "{preview}");
        assert_eq!(revision(&w).await, base, "预览不能改动目标");

        // 提交。
        let added = w.cli_ok(MANAGER, &[
            "manage", "rule", "add", TARGET, "--domain", "blocked.example", "--reject", "--yes",
            "--expect-revision", &base.to_string(),
        ]).await;
        assert_eq!(added["committed"], true, "{added}");
        assert_eq!(added["operation"]["status"], "applied", "{added}");
        assert_eq!(added["operation"]["active_revision"], base + 1, "{added}");
        // 同一条再加一次：已有相同规则，什么都不改。
        let again = w.cli_ok(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "blocked.example", "--reject", "--yes"]).await;
        assert_eq!(again["committed"], false, "{again}");
        assert_eq!(revision(&w).await, base + 1);

        // 目标本机看到是谁改的。
        let status = w.cli_ok(TARGET, &["manage", "status"]).await;
        assert_eq!(status["policy_status"]["active_revision"], base + 1, "{status}");
        assert_eq!(status["policy_status"]["source"]["kind"], "remote", "{status}");
        assert_eq!(status["policy_status"]["source"]["name"], MANAGER, "{status}");
        assert_eq!(status["policy_status"]["source"]["operation_id"], added["operation"]["operation_id"], "{status}");

        // 被遮蔽的新规则：预览给出警告与 --at 提示。
        let shadowed = w.cli_ok(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "www.blocked.example", "--via", "jp"]).await;
        let warnings = shadowed["warnings"].to_string();
        assert!(warnings.contains("--at 1"), "{shadowed}");
        let placed = w.cli_ok(MANAGER, &["manage", "rule", "add", TARGET, "--domain", "www.blocked.example", "--via", "jp", "--at", "1", "--yes"]).await;
        assert_eq!(placed["operation"]["status"], "applied", "{placed}");
        assert_eq!(routes(&w).await[0]["matcher"]["Domain"], "www.blocked.example");

        // 读取之后目标本机又改过：带 --expect-revision 的提交被拒绝，什么都不改。
        let seen = revision(&w).await;
        w.cli_ok(TARGET, &["route", "add", "--cidr", "203.0.113.0/24", "--reject"]).await;
        let status = w.cli_ok(TARGET, &["manage", "status"]).await;
        assert_eq!(status["policy_status"]["source"]["kind"], "local", "{status}");
        let before = routes(&w).await;
        let stale = w.cli(MANAGER, &[
            "manage", "rule", "rm", TARGET, "1", "--yes", "--expect-revision", &seen.to_string(), "--json",
        ]).await;
        assert_eq!(stale.code, EXIT_INVALID_STATE, "{}", stale.stderr);
        assert!(stale.stderr.contains("stale_revision"), "{}", stale.stderr);
        assert_eq!(routes(&w).await, before);

        // 删除：按匹配；不存在时列出候选并失败。
        let missing = w.cli(MANAGER, &["manage", "rule", "rm", TARGET, "nothing.example", "--yes", "--json"]).await;
        assert_eq!(missing.code, EXIT_INVALID_INPUT, "{}", missing.stderr);
        assert!(missing.stderr.contains("rule_not_found") && missing.stderr.contains("blocked.example"), "{}", missing.stderr);
        let removed = w.cli_ok(MANAGER, &["manage", "rule", "rm", TARGET, "blocked.example", "--yes"]).await;
        assert_eq!(removed["changes"][0]["op"], "remove", "{removed}");
        let after_rm = revision(&w).await;
        assert!(!routes(&w).await.to_string().contains("\"blocked.example\""));

        // 回滚：上一版作为新的发布。
        let rolled = w.cli_ok(MANAGER, &["manage", "rollback", TARGET, "--yes"]).await;
        assert_eq!(rolled["operation"]["active_revision"], after_rm + 1, "{rolled}");
        assert_eq!(routes(&w).await, before);
    },
}

scenario! {
    name: runtime_view_reports_launch_parameters_and_pending_restart,
    covers: "R154",
    nodes: ["manager", "managed"],
    real: yes,
    run: |w: World| async move {
        w.network(MANAGER, &[TARGET]).await;
        grant(&w, &["read-state"]).await;
        let denied = w.cli(MANAGER, &["manage", "state", TARGET, "--view", "runtime", "--json"]).await;
        assert_eq!(denied.code, EXIT_DENIED, "{}", denied.stderr);
        grant(&w, &["read-state", "read-diagnostics"]).await;

        let state = w.cli_ok(MANAGER, &["manage", "state", TARGET, "--view", "runtime"]).await;
        let runtime = &state["state"]["runtime"];
        assert!(runtime["observed_at"].is_u64(), "{state}");
        if !w.is_real() {
            // 仿真节点不是命令行启动的：写明原因，不伪造。
            assert!(runtime["launch"].is_null(), "{state}");
            assert!(runtime["unavailable"].as_str().is_some_and(|r| !r.is_empty()), "{state}");
            return;
        }
        let launch = &runtime["launch"];
        let params = launch["params"].as_array().expect("参数摘要");
        let value = |key: &str| {
            params.iter().find(|p| p["key"] == key).unwrap_or_else(|| panic!("缺少 {key}：{state}"))["value"].as_str().unwrap().to_string()
        };
        for key in ["relay", "rendezvous", "discovery", "tun", "proxy", "anchor", "serve_relay", "gateway"] {
            value(key);
        }
        assert_eq!(value("local_only"), "true");
        assert!(value("proxy").starts_with("127.0.0.1:"), "{state}");
        assert_eq!(launch["pending_restart"], serde_json::json!([]), "{state}");
        assert!(!launch["version"].as_str().unwrap().is_empty());

        // 系统级保活定义的参数与运行中的不同：待重启。
        let dir = w.data_dir(TARGET);
        let record = serde_json::json!({
            "manager": "systemd-user", "scope": "user",
            "args": ["--data-dir", dir.display().to_string(), "daemon", "--name", TARGET, "--local-only", "--tun", "nx0"],
        });
        std::fs::write(dir.join("autostart.json"), record.to_string()).unwrap();
        let state = w.cli_ok(MANAGER, &["manage", "state", TARGET, "--view", "runtime"]).await;
        let pending = &state["state"]["runtime"]["launch"]["pending_restart"];
        assert_eq!(pending[0]["kind"], "supervisor_args", "{state}");
        assert!(pending[0]["detail"].as_str().unwrap().contains("tun"), "{state}");
        assert_eq!(pending[0]["next_step"], "systemctl --user restart nexus.service", "{state}");
        let text = w.cli(MANAGER, &["manage", "state", TARGET, "--view", "runtime"]).await;
        assert!(text.stdout.contains("待重启生效") && text.stdout.contains("完整节点网卡"), "{}", text.stdout);
    },
}
