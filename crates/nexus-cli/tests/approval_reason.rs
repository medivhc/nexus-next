//! 审批补齐与 Vault 注入进程（M12.4，R116–R118）。功能点见 docs/feature-points/M12.4.md。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::time::Duration;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn error_line(stderr: &str) -> Value {
    json(stderr.lines().last().unwrap_or_default())
}

/// 在管理设备上签发一份凭据：`grants` 是允许授权，`asks` 是需本人即时批准的授权。
async fn issue(w: &World, admin: &str, label: &str, grants: &[&str], asks: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    for a in asks {
        args.extend(["--ask", a]);
    }
    let v = w.cli_ok(admin, &args).await;
    v["credential"].as_str().expect("应当输出凭据").to_string()
}

async fn as_agent(w: &World, node: &str, cred: &str, args: &[&str]) -> nexus_testkit::Output {
    let mut full = vec!["--agent", cred];
    full.extend_from_slice(args);
    w.cli(node, &full).await
}

/// 在 `approver` 上等到出现一张审批单（最多约 20 秒），返回它。
async fn wait_for_approval(w: &World, approver: &str, extra: &[&str]) -> Value {
    for _ in 0..100 {
        let mut args = vec!["approval", "ls"];
        args.extend_from_slice(extra);
        let v = w.cli_ok(approver, &args).await;
        if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("{approver} 上一直没有出现审批单");
}

async fn session_names(w: &World, node: &str, device: &str) -> Vec<String> {
    let v = w.cli_ok(node, &["session", "ls", device]).await;
    v["sessions"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect()
}

fn mcp_call(id: u64, tool: &str, args: Value) -> String {
    format!(
        "{}\n",
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": tool, "arguments": args } })
    )
}

scenario! {
    name: reason_reaches_the_approval_for_session_kill_and_mcp_tools,
    covers: "R116",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        for name in ["build", "logs"] {
            let t = w.term("laptop", &["ssh", "home", "--session", name]).await;
            t.expect_prompt().await;
            t.detach().await;
        }
        let cred = issue(&w, "laptop", "ci", &["term.session.list@home"], &["term.session.kill@home/session/*"]).await;

        // 命令行的 --reason：结束终端会话的审批单上有理由。
        let agent = as_agent(&w, "laptop", &cred, &["--reason", "清理卡住的构建", "session", "kill", "home", "build"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["capability"], "term.session.kill", "{a}");
            assert_eq!(a["resource"], "home/session/build", "{a}");
            assert_eq!(a["detail"], "结束终端会话 build", "{a}");
            assert_eq!(a["reason"], "清理卡住的构建", "{a}");
            w.cli_ok("laptop", &["approval", "approve", a["id"].as_str().unwrap()]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert_eq!(session_names(&w, "laptop", "home").await, ["logs"]);

        // 理由太长：命令直接失败，不生成审批单。
        let long = "长".repeat(257);
        let out = as_agent(&w, "laptop", &cred, &["--reason", &long, "session", "kill", "home", "logs"]).await;
        assert_eq!(out.code, 107, "{}", out.stderr);
        let v = w.cli_ok("laptop", &["approval", "ls"]).await;
        assert!(v["approvals"].as_array().unwrap().is_empty(), "{v}");

        // MCP：可能触发审批的工具都接受 reason。
        let list = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let out = w.cli_with_stdin("laptop", &["--agent", &cred, "mcp"], list.as_bytes()).await;
        let tools = json(out.stdout.lines().next().expect("应当有回应"))["result"]["tools"].clone();
        let with_reason: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["inputSchema"]["properties"]["reason"]["maxLength"] == 256)
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for name in [
            "nexus_status", "nexus_services", "nexus_exec", "nexus_session_ls", "nexus_session_kill", "nexus_drive_ls",
            "nexus_drive_read", "nexus_drive_write", "nexus_drive_rm", "nexus_drive_status", "nexus_drive_commit", "nexus_drive_where",
        ] {
            assert!(with_reason.contains(&name), "{name} 应当接受 reason：{with_reason:?}");
        }
        assert!(!with_reason.contains(&"nexus_ls"), "列出设备不会触发审批");

        // MCP 的 nexus_session_kill 带理由；被拒绝时是 denied_by_user 和说明。
        let input = mcp_call(2, "nexus_session_kill", serde_json::json!({ "node": "home", "session": "logs", "reason": "日志会话占内存" }));
        let mcp_args = ["--agent", cred.as_str(), "mcp"];
        let agent = w.cli_with_stdin("laptop", &mcp_args, input.as_bytes());
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["reason"], "日志会话占内存", "{a}");
            w.cli_ok("laptop", &["approval", "deny", a["id"].as_str().unwrap(), "--note", "日志还要看"]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        let reply = json(out.stdout.lines().next().expect("应当有回应"));
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(reply["result"]["structuredContent"]["code"], "denied_by_user", "{reply}");
        assert_eq!(reply["result"]["structuredContent"]["note"], "日志还要看", "{reply}");
        assert_eq!(session_names(&w, "laptop", "home").await, ["logs"]);

        // 不给理由时审批单的理由为空。
        w.cli_ok("home", &["approval", "timeout", "3s"]).await;
        let agent = as_agent(&w, "laptop", &cred, &["session", "kill", "home", "logs"]);
        let watcher = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["reason"], Value::Null, "{a}");
        };
        let (out, ()) = tokio::join!(agent, watcher);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");
    },
}

scenario! {
    name: local_drive_write_waits_for_approval,
    covers: "R116",
    nodes: ["laptop"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &[]).await;
        w.cli_ok("laptop", &["drive", "create", "notes"]).await;
        let cred = issue(&w, "laptop", "scribe", &["drive.read@laptop/drive/notes"], &["drive.write@laptop/drive/notes"]).await;

        let args = ["--agent", cred.as_str(), "--reason", "记会议纪要", "drive", "put", "notes:/a.txt", "--json"];
        let agent = w.cli_with_stdin("laptop", &args, b"minutes");
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["capability"], "drive.write", "{a}");
            assert_eq!(a["resource"], "laptop/drive/notes", "{a}");
            assert_eq!(a["reason"], "记会议纪要", "{a}");
            w.cli_ok("laptop", &["approval", "approve", a["id"].as_str().unwrap()]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);
        // R199：agent 未提交的改动只有它自己看得到；人要等 agent commit 后才可见。
        let seen = as_agent(&w, "laptop", &cred, &["drive", "cat", "notes:/a.txt"]).await;
        assert_eq!((seen.code, seen.stdout.as_str()), (0, "minutes"), "{}", seen.stderr);

        // 超时：按拒绝处理，文件没有写入。
        w.cli_ok("laptop", &["approval", "timeout", "1s"]).await;
        let args = ["--agent", cred.as_str(), "drive", "put", "notes:/b.txt", "--json"];
        let out = w.cli_with_stdin("laptop", &args, b"late").await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");
        assert_eq!(w.cli("laptop", &["drive", "cat", "notes:/b.txt"]).await.code, 109);
        // 读是允许授权：不用审批。
        let out = as_agent(&w, "laptop", &cred, &["drive", "cat", "notes:/a.txt"]).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "minutes"), "{}", out.stderr);
    },
}

scenario! {
    name: remembered_denial_skips_later_asks_until_revoked,
    covers: "R117",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let t = w.term("laptop", &["ssh", "home", "--session", "build"]).await;
        t.expect_prompt().await;
        t.detach().await;
        let cred = issue(&w, "laptop", "ci", &[], &["term.exec@home", "term.session.kill@home/session/*"]).await;

        // 拒绝并记住 10 分钟。
        let agent = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "one"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            let id = a["id"].as_str().unwrap().to_string();
            let v = w.cli_ok("laptop", &["approval", "deny", &id, "--note", "今天别动 home", "--remember", "10m"]).await;
            assert_eq!(v["outcome"], "denied_by_user", "{v}");
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        let e = error_line(&out.stderr);
        assert_eq!((e["error"].as_str(), e["note"].as_str()), (Some("denied_by_user"), Some("今天别动 home")), "{e}");

        // 期内同一能力和资源：立即拒绝，不生成审批单（超时 1 秒，真生成了也只会超时，而不是被本人拒绝）。
        w.cli_ok("home", &["approval", "timeout", "1s"]).await;
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "two"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let e = error_line(&out.stderr);
        assert_eq!((e["error"].as_str(), e["note"].as_str()), (Some("denied_by_user"), Some("今天别动 home")), "{e}");
        let v = w.cli_ok("laptop", &["approval", "ls"]).await;
        assert!(v["approvals"].as_array().unwrap().is_empty(), "{v}");
        let audit = w.cli_ok("home", &["audit"]).await;
        let denials = audit["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["principal"]["label"] == "ci" && e["reason"] == "denied_by_user")
            .count();
        assert_eq!(denials, 2, "两次拒绝都记入审计：{audit}");

        // 记住的裁决：拒绝列出来。
        let v = w.cli_ok("laptop", &["approval", "rules", "--node", "home"]).await;
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{v}");
        assert_eq!(rules[0]["decision"], "deny", "{v}");
        assert_eq!(rules[0]["agent"], "ci", "{v}");
        assert_eq!(rules[0]["capability"], "term.exec", "{v}");
        assert_eq!(rules[0]["resource"], "home", "{v}");
        assert_eq!(rules[0]["note"], "今天别动 home", "{v}");
        assert!(rules[0]["until_ms"].is_u64(), "{v}");

        // 别的能力不受影响：照常生成审批单；放行时 --remember 等同 --ttl。
        w.cli_ok("home", &["approval", "timeout", "45s"]).await;
        let agent = as_agent(&w, "laptop", &cred, &["session", "kill", "home", "build"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["capability"], "term.session.kill", "{a}");
            let v = w.cli_ok("laptop", &["approval", "approve", a["id"].as_str().unwrap(), "--remember", "10m"]).await;
            assert_eq!(v["outcome"], "approved_ttl", "{v}");
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);
        let v = w.cli_ok("home", &["approval", "rules"]).await;
        let decisions: Vec<&str> = v["rules"].as_array().unwrap().iter().map(|r| r["decision"].as_str().unwrap()).collect();
        assert_eq!(decisions, ["allow", "deny"], "{v}");

        // 不合法的时长：裁决失败。
        w.cli_ok("home", &["approval", "timeout", "1s"]).await;
        let bad = w.cli("laptop", &["approval", "deny", "00000000", "--remember", "soon"]).await;
        assert_eq!(bad.code, 102, "{}", bad.stderr);

        // 清除记住的裁决之后又要审批。
        let v = w.cli_ok("laptop", &["approval", "revoke-grant", "--node", "home"]).await;
        assert_eq!(v["revoked"], 2, "{v}");
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "three"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");
        let v = w.cli_ok("home", &["approval", "rules"]).await;
        assert!(v["rules"].as_array().unwrap().is_empty(), "{v}");
    },
}

scenario! {
    name: run_secret_injects_vault_entries_without_printing_them,
    covers: "R118",
    nodes: ["laptop", "home"],
    sim: (pending "nexus run 启动真实的进程"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("laptop", &["vault", "put", "openai", "--value", "sk-test-123", "--device", "home"]).await;
        w.cli_ok("laptop", &["vault", "put", "db", "--value", "pg-pass-456", "--device", "home"]).await;

        let script = r#"test "$OPENAI_API_KEY" = sk-test-123 && test "$DB_PASS" = pg-pass-456 && echo matched"#;
        let out = w
            .cli("home", &["run", "--secret", "OPENAI_API_KEY=vault:openai", "--secret", "DB_PASS=vault:db", "--", "sh", "-c", script])
            .await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "matched\n"), "{}", out.stderr);
        for secret in ["sk-test-123", "pg-pass-456"] {
            assert!(!out.stderr.contains(secret), "秘密不出现在 nexus 的输出里：{}", out.stderr);
        }
        // 退出码是程序的退出码。
        let out = w.cli("home", &["run", "--secret", "K=vault:openai", "--", "sh", "-c", "exit 7"]).await;
        assert_eq!(out.code, 7, "{}", out.stderr);

        // agent：读取命中 ask 时等审批，审批单上有理由；放行后程序启动。
        let cred = issue(&w, "laptop", "it", &[], &["vault.read@home/vault/openai"]).await;
        let agent = as_agent(&w, "home", &cred, &["--reason", "跑一次集成测试", "run", "--secret", "KEY=vault:openai", "--", "sh", "-c", "echo started"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &["--node", "home"]).await;
            assert_eq!(a["capability"], "vault.read", "{a}");
            assert_eq!(a["resource"], "home/vault/openai", "{a}");
            assert_eq!(a["detail"], "读取 Vault 条目 openai", "{a}");
            assert_eq!(a["reason"], "跑一次集成测试", "{a}");
            w.cli_ok("laptop", &["approval", "approve", a["id"].as_str().unwrap()]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "started\n"), "{}", out.stderr);
        assert!(!out.stderr.contains("sk-test-123"), "{}", out.stderr);
    },
}

scenario! {
    name: run_secret_refuses_to_start_on_bad_input_or_denial,
    covers: "R118",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("laptop", &["vault", "put", "openai", "--value", "sk-test-123", "--device", "home"]).await;
        w.cli_ok("laptop", &["vault", "put", "db", "--value", "pg-pass-456", "--device", "home"]).await;
        // 程序一旦启动就会失败的命令：确认它没被启动。
        let never = ["--", "nexus-test-program-that-does-not-exist"];

        for bad in ["1X=vault:openai", "KEY=openai", "KEY", "KEY=vault:", "BAD-NAME=vault:openai"] {
            let mut args = vec!["run", "--secret", bad];
            args.extend_from_slice(&never);
            let out = w.cli("home", &args).await;
            assert_eq!(out.code, 107, "{bad}: {}", out.stderr);
        }
        let mut args = vec!["run", "--secret", "KEY=vault:missing"];
        args.extend_from_slice(&never);
        let out = w.cli("home", &args).await;
        assert_eq!(out.code, 109, "条目不存在：{}", out.stderr);
        let out = w.cli("home", &["run", "--", "true"]).await;
        assert_eq!(out.code, 102, "--use 和 --secret 至少一个：{}", out.stderr);

        // agent：被拒绝时程序不启动，输出不含秘密；没有授权的条目直接 105；每次取用都记入审计。
        let cred = issue(&w, "laptop", "it", &[], &["vault.read@home/vault/openai"]).await;
        let mut args = vec!["--agent", cred.as_str(), "run", "--secret", "KEY=vault:openai"];
        args.extend_from_slice(&never);
        let agent = w.cli("home", &args);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &["--node", "home"]).await;
            w.cli_ok("laptop", &["approval", "deny", a["id"].as_str().unwrap(), "--note", "不需要"]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied_by_user");
        assert!(!out.stderr.contains("sk-test-123") && !out.stdout.contains("sk-test-123"));

        let mut args = vec!["--agent", cred.as_str(), "run", "--secret", "KEY=vault:db"];
        args.extend_from_slice(&never);
        let out = w.cli("home", &args).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied");

        let audit = w.cli_ok("home", &["audit"]).await;
        let reads: Vec<(String, String)> = audit["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["principal"]["label"] == "it" && e["capability"] == "vault.read")
            .map(|e| (e["resource"].as_str().unwrap().to_string(), e["outcome"].as_str().unwrap().to_string()))
            .collect();
        assert!(reads.contains(&("home/vault/openai".into(), "ask".into())), "{reads:?}");
        assert!(reads.contains(&("home/vault/openai".into(), "deny".into())), "{reads:?}");
        assert!(reads.contains(&("home/vault/db".into(), "deny".into())), "{reads:?}");
    },
}
