//! 跨设备随需审批的验收场景（M12.1）。功能点见 docs/feature-points/M12.1.md。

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

/// 审计里某个 agent 的事件：(outcome, reason)。
async fn audit_outcomes(w: &World, node: &str, label: &str) -> Vec<(String, Option<String>)> {
    let v = w.cli_ok(node, &["audit"]).await;
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["principal"]["label"] == label)
        .map(|e| (e["outcome"].as_str().unwrap().to_string(), e["reason"].as_str().map(str::to_string)))
        .collect()
}

scenario! {
    name: ask_grant_suspends_until_approved_once_and_second_decision_conflicts,
    covers: "R95, R96",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "laptop", "ci", &[], &["term.exec@home"]).await;

        let agent = as_agent(&w, "laptop", &cred, &["exec", "home", "--reason", "检查版本", "--", "echo", "ok"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["node"], "home", "{a}");
            assert_eq!(a["agent"], "ci", "{a}");
            assert_eq!(a["via"], "laptop", "{a}");
            assert_eq!(a["capability"], "term.exec", "{a}");
            assert_eq!(a["resource"], "home", "{a}");
            assert_eq!(a["detail"], "echo ok", "{a}");
            assert_eq!(a["reason"], "检查版本", "{a}");
            let id = a["id"].as_str().unwrap().to_string();
            let v = w.cli_ok("laptop", &["approval", "approve", &id]).await;
            assert_eq!((v["node"].as_str(), v["outcome"].as_str()), (Some("home"), Some("approved_once")), "{v}");
            id
        };
        let (out, id) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "ok\n"), "{}", out.stderr);

        // 第一个有效裁决已经生效：再裁决是状态冲突。
        let again = w.cli("laptop", &["approval", "deny", &id, "--node", "home"]).await;
        assert_eq!(again.code, 106, "{}", again.stderr);
        let again = w.cli("laptop", &["approval", "approve", &id]).await;
        assert_eq!(again.code, 106, "不指定设备时同样找到这张单子：{}", again.stderr);
        // 单次放行不留下放行：下一次又要审批（超时 1 秒，按拒绝处理）。
        w.cli_ok("home", &["approval", "timeout", "1s"]).await;
        let next = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(next.code, 105, "{}", next.stderr);
        assert_eq!(error_line(&next.stderr)["error"], "approval_timeout");

        let events = audit_outcomes(&w, "home", "ci").await;
        assert!(events.contains(&("ask".into(), None)), "{events:?}");
        assert!(events.contains(&("approved".into(), None)), "{events:?}");
    },
}

scenario! {
    name: approval_timeout_is_a_denial_and_is_audited,
    covers: "R95, R99",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "laptop", "ci", &[], &["term.exec@home"]).await;
        let v = w.cli_ok("home", &["approval", "timeout"]).await;
        assert_eq!(v["timeout_ms"], 45_000, "默认 45 秒：{v}");
        let v = w.cli_ok("home", &["approval", "timeout", "1s"]).await;
        assert_eq!(v["timeout_ms"], 1_000, "{v}");
        let bad = w.cli("home", &["approval", "timeout", "11m"]).await;
        assert_eq!(bad.code, 107, "{}", bad.stderr);

        // agent 在目标设备本机上执行：同样挂起，超时按拒绝处理。
        let out = as_agent(&w, "home", &cred, &["exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");
        assert!(out.stdout.is_empty(), "超时不会执行：{}", out.stdout);
        // 经另一台设备发起：同样。
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");

        let events = audit_outcomes(&w, "home", "ci").await;
        assert_eq!(events.iter().filter(|e| e.0 == "ask").count(), 2, "{events:?}");
        assert_eq!(events.iter().filter(|e| e.1.as_deref() == Some("approval_timeout")).count(), 2, "{events:?}");
        assert!(!events.iter().any(|e| e.0 == "approved" || e.0 == "allow"), "超时从不变成放行：{events:?}");
        // 超时的单子不再列出，也不能再放行。
        let v = w.cli_ok("laptop", &["approval", "ls"]).await;
        assert_eq!(v["approvals"].as_array().unwrap().len(), 0, "{v}");
    },
}

scenario! {
    name: ttl_approval_skips_later_asks_until_revoked,
    covers: "R97",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "laptop", "ci", &[], &["term.exec@home"]).await;

        let approve_ttl = || async {
            let a = wait_for_approval(&w, "laptop", &["--node", "home"]).await;
            let id = a["id"].as_str().unwrap().to_string();
            let v = w.cli_ok("laptop", &["approval", "approve", &id, "--node", "home", "--ttl", "10m"]).await;
            assert_eq!(v["outcome"], "approved_ttl", "{v}");
            assert!(v["until_ms"].is_u64(), "{v}");
        };
        let (out, ()) = tokio::join!(as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "one"]), approve_ttl());
        assert_eq!((out.code, out.stdout.as_str()), (0, "one\n"), "{}", out.stderr);

        // 期内同一 agent、同一能力和资源：直接放行，不生成审批单（超时设成 1 秒，真要审批就会失败）。
        w.cli_ok("home", &["approval", "timeout", "1s"]).await;
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "two"]).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "two\n"), "{}", out.stderr);
        let v = w.cli_ok("laptop", &["approval", "ls"]).await;
        assert!(v["approvals"].as_array().unwrap().is_empty(), "{v}");

        // 清除限时放行后又要审批。
        let v = w.cli_ok("laptop", &["approval", "revoke-grant", "ci", "--node", "home"]).await;
        assert_eq!((v["node"].as_str(), v["revoked"].as_u64()), (Some("home"), Some(1)), "{v}");
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "three"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");

        // 再限时放行一次，然后撤销 agent：立即失效。
        w.cli_ok("home", &["approval", "timeout", "45s"]).await;
        let (out, ()) = tokio::join!(as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "four"]), approve_ttl());
        assert_eq!(out.code, 0, "{}", out.stderr);
        w.cli_ok("laptop", &["agent", "revoke", "ci"]).await;
        let out = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "five"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied");
    },
}

scenario! {
    name: mcp_passes_reason_and_reports_denied_by_user,
    covers: "R98",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "laptop", "ci", &["node.info@home"], &["term.exec@home"]).await;
        let call = |id: u64, args: Value| serde_json::json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": "nexus_exec", "arguments": args },
        });
        let input = format!(
            "{}\n",
            call(1, serde_json::json!({ "node": "home", "command": ["echo", "ok"], "reason": "重启测试环境容器以验证补丁" }))
        );
        let mcp_args = ["--agent", cred.as_str(), "mcp"];
        let agent = w.cli_with_stdin("laptop", &mcp_args, input.as_bytes());
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["reason"], "重启测试环境容器以验证补丁", "{a}");
            let id = a["id"].as_str().unwrap().to_string();
            let v = w.cli_ok("laptop", &["approval", "deny", &id, "--note", "先跑单测"]).await;
            assert_eq!(v["outcome"], "denied_by_user", "{v}");
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);
        let reply = json(out.stdout.lines().next().expect("应当有回应"));
        let result = &reply["result"];
        assert_eq!(result["isError"], true, "{reply}");
        assert_eq!(result["structuredContent"]["code"], "denied_by_user", "{reply}");
        assert_eq!(result["structuredContent"]["note"], "先跑单测", "{reply}");

        // 没有授权时是 denied，和被本人拒绝区分开。
        let input = format!("{}\n", serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "nexus_session_kill", "arguments": { "node": "home", "session": "main" } },
        }));
        let out = w.cli_with_stdin("laptop", &["--agent", &cred, "mcp"], input.as_bytes()).await;
        let reply = json(out.stdout.lines().next().expect("应当有回应"));
        assert_eq!(reply["result"]["structuredContent"]["code"], "denied", "{reply}");

        // 拒绝也在命令行上区分出来：退出码 105，错误种类 denied_by_user，带说明。
        let agent = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "ok"]);
        let approver = async {
            let a = wait_for_approval(&w, "laptop", &[]).await;
            assert_eq!(a["reason"], Value::Null, "没有给理由：{a}");
            let id = a["id"].as_str().unwrap().to_string();
            w.cli_ok("laptop", &["approval", "deny", &id]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied_by_user");
    },
}

scenario! {
    name: agents_cannot_approve_and_members_need_set_approver,
    covers: "R96, R99",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        // 即使有通配授权，agent 也不能使用审批接口。
        let wild = issue(&w, "laptop", "wild", &["*@**"], &[]).await;
        let cred = issue(&w, "laptop", "ci", &[], &["term.exec@home"]).await;
        for args in [
            &["approval", "ls"][..],
            &["approval", "ls", "--node", "home"],
            &["approval", "approve", "00000000"],
            &["approval", "deny", "00000000", "--node", "laptop"],
            &["approval", "revoke-grant"],
            &["approval", "timeout", "1s"],
            &["device", "set-approver", "phone", "on"],
        ] {
            for c in [&wild, &cred] {
                let out = as_agent(&w, "home", c, args).await;
                assert_eq!(out.code, 105, "{args:?}: {}", out.stderr);
            }
        }
        let events = audit_outcomes(&w, "home", "wild").await;
        let forbidden = events.iter().filter(|e| e.1.as_deref() == Some("approval_forbidden")).count();
        assert!(forbidden >= 6, "agent 的尝试记入审计：{events:?}");

        // 成员设备默认不是审批设备。
        let out = w.cli("phone", &["approval", "ls", "--node", "home"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        // 裁决的尝试记入审计（被拒的“列出”不记：网页和 Android 会定时问遍各设备，见 M12.2、M12.3）。
        let out = w.cli("phone", &["approval", "approve", "no-such-id", "--node", "home"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let events: Vec<Value> = w.cli_ok("home", &["audit"]).await["events"].as_array().unwrap().clone();
        assert!(events.iter().any(|e| e["reason"] == "not_approver" && e["principal"]["device"] == "phone"), "{events:?}");

        // 在目标设备上打开它的审批资格之后可以查看和放行。
        let v = w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;
        assert_eq!(v["approvers"], serde_json::json!(["phone"]), "{v}");
        let agent = as_agent(&w, "laptop", &cred, &["exec", "home", "--", "echo", "ok"]);
        let approver = async {
            let a = wait_for_approval(&w, "phone", &["--node", "home"]).await;
            let id = a["id"].as_str().unwrap().to_string();
            // phone 不是 laptop 的审批设备：问遍各设备时略过 laptop，仍能找到 home 上的单子。
            w.cli_ok("phone", &["approval", "approve", &id]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "ok\n"), "{}", out.stderr);

        // 关掉之后又不行了。
        w.cli_ok("home", &["device", "set-approver", "phone", "off"]).await;
        let out = w.cli("phone", &["approval", "ls", "--node", "home"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
    },
}
