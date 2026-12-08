//! agent 的结构化询问（R139 `ask_human`）。功能点见 docs/feature-points/agent-phone.md 的「R139 实现」。
//!
//! 仿真和真实后端共用同一组场景：home 是 agent 所在的成员设备，laptop 是管理设备（默认的审批设备）。

use nexus_core_proto::question::{Answer, QuestionKind, QuestionOutcome, Reply};
use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Browser, World};
use serde_json::Value;
use std::time::Duration;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

async fn issue(w: &World, label: &str, grants: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

/// agent 在 home 上提问（`--json`），返回退出码与解析后的标准输出（没有输出时为 Null）。
async fn ask(w: &World, cred: &str, args: &[&str]) -> (i32, Value, String) {
    let mut full = vec!["--agent", cred, "ask-human"];
    full.extend_from_slice(args);
    full.push("--json");
    let out = w.cli("home", &full).await;
    let v = if out.stdout.trim().is_empty() { Value::Null } else { json(out.stdout.trim()) };
    (out.code, v, out.stderr)
}

/// 在 `approver` 上等到出现一个问题（最多约 20 秒），返回它。
async fn wait_for_question(w: &World, approver: &str) -> Value {
    for _ in 0..100 {
        let v = w.cli_ok(approver, &["questions", "ls"]).await;
        if let Some(first) = v["questions"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("{approver} 上一直没有出现问题");
}

/// home 的审计里这个 agent 的 human.ask 事件：(outcome, reason)。
async fn ask_audit(w: &World, label: &str) -> Vec<(String, Option<String>)> {
    let v = w.cli_ok("home", &["audit"]).await;
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["principal"]["label"] == label && e["capability"] == "human.ask")
        .map(|e| (e["outcome"].as_str().unwrap().to_string(), e["reason"].as_str().map(str::to_string)))
        .collect()
}

/// 每个登录标签一把独立的软件通行密钥（种子取自标签），免得两次登记落到同一把密钥上。
fn passkey_for(label: &str) -> SoftAuthenticator {
    let mut seed = [42u8; 32];
    for (i, b) in label.bytes().enumerate().take(32) {
        seed[i] ^= b;
    }
    SoftAuthenticator::new(seed, "bewith.link", "https://bewith.link")
}

async fn logged_in(w: &World, label: &str, grants: &[&str]) -> Browser {
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    let mut auth = passkey_for(label);
    w.browser().await.enroll(&link, &auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

scenario! {
    name: confirm_question_is_answered_on_the_admin_device_and_audited,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["human.ask@home"]).await;

        let agent = ask(&w, &cred, &["继续部署到 staging 吗？", "--reason", "发版前确认"]);
        let approver = async {
            let q = wait_for_question(&w, "laptop").await;
            assert_eq!((q["node"].as_str(), q["agent"].as_str(), q["type"].as_str()), (Some("home"), Some("ci"), Some("confirm")), "{q}");
            assert_eq!(q["prompt"], "继续部署到 staging 吗？", "{q}");
            assert_eq!(q["reason"], "发版前确认", "{q}");
            let id = q["id"].as_str().unwrap().to_string();
            // 题型不符的回答被拒，问题仍在。
            let bad = w.cli("laptop", &["questions", "answer", &id, "--text", "好"]).await;
            assert_eq!(bad.code, 102, "{}", bad.stderr);
            let v = w.cli_ok("laptop", &["questions", "answer", &id, "--yes"]).await;
            assert_eq!((v["node"].as_str(), v["outcome"].as_str()), (Some("home"), Some("answered")), "{v}");
            id
        };
        let ((code, v, stderr), id) = tokio::join!(agent, approver);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!((v["status"].as_str(), v["type"].as_str()), (Some("answered"), Some("confirm")), "{v}");
        assert_eq!(v["answer"]["value"], true, "{v}");
        assert_eq!(v["answer"]["labels"], serde_json::json!(["yes"]), "{v}");
        assert_eq!(v["id"], id.as_str());

        // 第一个回答已经生效：再回答是状态冲突。
        let again = w.cli("laptop", &["questions", "decline", &id, "--node", "home"]).await;
        assert_eq!(again.code, 106, "{}", again.stderr);

        let events = ask_audit(&w, "ci").await;
        assert!(events.contains(&("allow".into(), None)), "询问授权的判定：{events:?}");
        assert!(events.contains(&("ask".into(), None)), "{events:?}");
        assert!(events.contains(&("answered".into(), None)), "{events:?}");
        // 谁回答的也记下来。
        let v = w.cli_ok("home", &["audit"]).await;
        assert!(
            v["events"].as_array().unwrap().iter().any(|e| e["capability"] == "approval.answer" && e["peer"] == "laptop"),
            "{v}"
        );
        // 不带 --json 时回答原样写到标准输出。
        let plain = {
            let args = ["--agent", &cred, "ask-human", "要回滚吗？"];
            let agent = w.cli("home", &args);
            let approver = async {
                let q = wait_for_question(&w, "laptop").await;
                w.cli_ok("laptop", &["questions", "answer", q["id"].as_str().unwrap(), "--no"]).await;
            };
            tokio::join!(agent, approver).0
        };
        assert_eq!((plain.code, plain.stdout.as_str()), (0, "no\n"), "{}", plain.stderr);
    },
}

scenario! {
    name: single_choice_over_mcp_returns_the_chosen_option,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["human.ask@**"]).await;
        let requests = [
            serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "ask_human", "arguments": {
                    "prompt": "部署到哪里？", "type": "single", "options": ["staging", "prod", "canary"],
                    "reason": "选择发布环境", "timeout_s": 60,
                } },
            }),
        ];
        let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
        let args = ["--agent", &cred, "mcp"];
        let mcp = w.cli_with_stdin("home", &args, input.as_bytes());
        let approver = async {
            let q = wait_for_question(&w, "laptop").await;
            assert_eq!(q["type"], "single", "{q}");
            assert_eq!(q["options"], serde_json::json!(["staging", "prod", "canary"]), "{q}");
            assert_eq!(q["reason"], "选择发布环境", "{q}");
            let id = q["id"].as_str().unwrap();
            let bad = w.cli("laptop", &["questions", "answer", id, "--choose", "prod", "--choose", "canary"]).await;
            assert_eq!(bad.code, 102, "单选只能选一个：{}", bad.stderr);
            let bad = w.cli("laptop", &["questions", "answer", id, "--choose", "dev"]).await;
            assert_eq!(bad.code, 107, "{}", bad.stderr);
            w.cli_ok("laptop", &["questions", "answer", id, "--choose", "prod"]).await;
        };
        let (out, ()) = tokio::join!(mcp, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);
        let replies: Vec<Value> = out.stdout.lines().map(json).collect();
        let tool = replies[0]["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "ask_human").cloned();
        let tool = tool.expect("tools/list 里应当有 ask_human");
        assert_eq!(tool["inputSchema"]["properties"]["type"]["enum"], serde_json::json!(["confirm", "single", "multi", "text"]));
        let result = &replies[1]["result"];
        assert_eq!(result["isError"], false, "{result}");
        let s = &result["structuredContent"];
        assert_eq!((s["status"].as_str(), s["type"].as_str()), (Some("answered"), Some("single")), "{s}");
        assert_eq!((s["answer"]["index"].as_u64(), &s["answer"]["labels"]), (Some(1), &serde_json::json!(["prod"])), "{s}");
    },
}

scenario! {
    name: multi_choice_is_answered_from_a_web_login_with_approval_grant,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let browser = logged_in(&w, "phone", &["approval.*@**", "node.info@**"]).await;
        let cred = issue(&w, "ci", &["human.ask@home"]).await;
        let agent = ask(&w, &cred, &["要清理哪些缓存？", "--type", "multi", "--option", "npm", "--option", "cargo", "--option", "pip"]);
        let approver = async {
            let q = loop {
                let (list, _) = browser.questions().await;
                if let Some(q) = list.into_iter().next() {
                    break q;
                }
                w.run_for(Duration::from_millis(200)).await;
            };
            assert_eq!((q.node.as_str(), q.agent_label.as_str(), q.spec.kind), ("home", "ci", QuestionKind::Multi), "{q:?}");
            let bad = browser.question_answer("home", &q.id, Reply::Answer(Answer::Multi(vec![])));
            assert_eq!(bad.await.unwrap_err().code, nexus_wire::ErrorCode::InvalidInput, "多选至少一项");
            let outcome = browser.question_answer("home", &q.id, Reply::Answer(Answer::Multi(vec![0, 2]))).await.expect("应当能回答");
            assert_eq!(outcome, QuestionOutcome::Answered(Answer::Multi(vec![0, 2])));
        };
        let ((code, v, stderr), ()) = tokio::join!(agent, approver);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(v["answer"]["indices"], serde_json::json!([0, 2]), "{v}");
        assert_eq!(v["answer"]["labels"], serde_json::json!(["npm", "pip"]), "回答原样回到 agent：{v}");

        // 没有审批授权的网页登录看不到问题。
        let other = logged_in(&w, "tablet", &["node.info@**"]).await;
        let agent = ask(&w, &cred, &["还在吗？", "--timeout", "2s"]);
        let watcher = async {
            w.run_for(Duration::from_millis(500)).await;
            let denied = other.question_list("home").await.unwrap_err();
            assert_eq!(denied.code, nexus_wire::ErrorCode::Denied, "{denied:?}");
            assert!(other.questions().await.0.is_empty());
        };
        let ((code, _, _), ()) = tokio::join!(agent, watcher);
        assert_eq!(code, 124);
    },
}

scenario! {
    name: text_question_targets_one_approver_and_limits_answer_length,
    covers: "R139",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        let cred = issue(&w, "ci", &["human.ask@home"]).await;
        // phone 不是 home 的审批设备：不能把问题只发给它。
        let (code, _, stderr) = ask(&w, &cred, &["提交说明？", "--type", "text", "--to", "phone"]).await;
        assert_eq!(code, 107, "{stderr}");
        w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;

        let agent = ask(&w, &cred, &["提交说明写什么？", "--type", "text", "--to", "phone"]);
        let approver = async {
            let q = wait_for_question(&w, "phone").await;
            // 指定了目标审批设备：管理设备也看不到、答不了。
            let v = w.cli_ok("laptop", &["questions", "ls"]).await;
            assert!(v["questions"].as_array().unwrap().is_empty(), "{v}");
            let id = q["id"].as_str().unwrap();
            let other = w.cli("laptop", &["questions", "decline", id, "--node", "home"]).await;
            assert_eq!(other.code, 109, "{}", other.stderr);
            let long = "长".repeat(501);
            let bad = w.cli("phone", &["questions", "answer", id, "--text", &long]).await;
            assert_eq!(bad.code, 107, "文本回答有长度上限：{}", bad.stderr);
            w.cli_ok("phone", &["questions", "answer", id, "--text", "修复登录超时\n并补测试"]).await;
        };
        let ((code, v, stderr), ()) = tokio::join!(agent, approver);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(v["answer"]["text"], "修复登录超时\n并补测试", "{v}");
    },
}

scenario! {
    name: timeout_is_never_an_answer_and_decline_is_distinct,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["human.ask@home"]).await;

        let (code, v, stderr) = ask(&w, &cred, &["选哪个？", "--type", "single", "--option", "a", "--option", "b", "--timeout", "1s"]).await;
        assert_eq!(code, 124, "{stderr}");
        assert_eq!((v["status"].as_str(), v["code"].as_str()), (Some("timeout"), Some("timeout")), "{v}");
        assert!(v.get("answer").is_none(), "超时不当成任何选项：{v}");
        let v = w.cli_ok("laptop", &["questions", "ls"]).await;
        assert!(v["questions"].as_array().unwrap().is_empty(), "超时的问题不再列出：{v}");

        let agent = ask(&w, &cred, &["现在能重启 home 吗？"]);
        let approver = async {
            let q = wait_for_question(&w, "laptop").await;
            let v = w.cli_ok("laptop", &["questions", "decline", q["id"].as_str().unwrap(), "--note", "等我开完会"]).await;
            assert_eq!(v["outcome"], "declined", "{v}");
        };
        let ((code, v, stderr), ()) = tokio::join!(agent, approver);
        assert_eq!(code, 111, "{stderr}");
        assert_eq!((v["status"].as_str(), v["note"].as_str()), (Some("declined"), Some("等我开完会")), "{v}");

        // 不合法的问题在提问前就被拒。
        let (code, _, stderr) = ask(&w, &cred, &["选哪个？", "--type", "single", "--option", "only"]).await;
        assert_eq!(code, 107, "{stderr}");
        let (code, _, stderr) = ask(&w, &cred, &["好吗？", "--timeout", "11m"]).await;
        assert_eq!(code, 107, "{stderr}");

        let events = ask_audit(&w, "ci").await;
        assert!(events.contains(&("deny".into(), Some("approval_timeout".into()))), "{events:?}");
        assert!(events.contains(&("deny".into(), Some("denied_by_user".into()))), "{events:?}");
        assert!(!events.iter().any(|e| e.0 == "answered"), "{events:?}");
    },
}

scenario! {
    name: agent_without_ask_grant_is_denied_and_cannot_answer,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["node.info@**", "term.exec@**"]).await;
        let (code, v, stderr) = ask(&w, &cred, &["我可以继续吗？"]).await;
        assert_eq!(code, 105, "{stderr}");
        assert_eq!(v, Value::Null, "{v}");
        assert_eq!(error_line(&stderr)["error"], "denied", "{stderr}");
        let v = w.cli_ok("laptop", &["questions", "ls"]).await;
        assert!(v["questions"].as_array().unwrap().is_empty(), "审批设备上看不到问题：{v}");
        let events = ask_audit(&w, "ci").await;
        assert_eq!(events, [("deny".to_string(), Some("no_matching_grant".to_string()))], "{events:?}");

        // 询问授权不能写成 --ask。
        let asks = w.cli_ok("laptop", &["agent", "issue", "--label", "asker", "--ttl", "1h", "--ask", "human.ask@home"]).await;
        let (code, _, stderr) = ask(&w, asks["credential"].as_str().unwrap(), &["好吗？"]).await;
        assert_eq!(code, 105, "{stderr}");

        // agent 只能问，不能看问题，也不能代本人回答（即使有通配授权）。
        let all = issue(&w, "root-ish", &["*@**"]).await;
        let ls = w.cli("home", &["--agent", &all, "questions", "ls", "--json"]).await;
        assert_eq!(ls.code, 105, "{}", ls.stderr);
        let ans = w.cli("home", &["--agent", &all, "questions", "decline", "00000000", "--json"]).await;
        assert_eq!(ans.code, 105, "{}", ans.stderr);
        // 不带凭据（本人）不能提问。
        let me = w.cli("home", &["ask-human", "好吗？"]).await;
        assert_eq!(me.code, 107, "{}", me.stderr);
    },
}

scenario! {
    name: revoking_the_agent_ends_its_pending_question,
    covers: "R139",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["human.ask@home"]).await;
        let agent = ask(&w, &cred, &["要删除旧分支吗？", "--timeout", "5m"]);
        let admin = async {
            let q = wait_for_question(&w, "laptop").await;
            w.cli_ok("laptop", &["agent", "revoke", "ci"]).await;
            q["id"].as_str().unwrap().to_string()
        };
        let ((code, _, stderr), id) = tokio::join!(agent, admin);
        assert_eq!(code, 105, "撤销后挂起的问题立即结束：{stderr}");
        assert_eq!(error_line(&stderr)["error"], "denied", "{stderr}");
        let v = w.cli_ok("laptop", &["questions", "ls"]).await;
        assert!(v["questions"].as_array().unwrap().is_empty(), "{v}");
        let late = w.cli("laptop", &["questions", "answer", &id, "--yes", "--node", "home"]).await;
        assert_eq!(late.code, 109, "已结束的问题不在待回答列表里：{}", late.stderr);
        let events = ask_audit(&w, "ci").await;
        assert!(events.contains(&("deny".into(), Some("agent_revoked".into()))), "{events:?}");
    },
}

scenario! {
    name: management_page_lists_and_answers_through_the_whitelisted_ipc,
    covers: "R139",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        use nexus_cli::management::{query, Request};
        use nexus_cli::UnixCtl;
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ui", &["human.ask@home"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let op = |v: Value| -> Request { serde_json::from_value(v).expect("management operation") };

        let agent = ask(&w, &cred, &["部署到哪里？", "--type", "single", "--option", "staging", "--option", "prod"]);
        let page = async {
            let mut row = Value::Null;
            for _ in 0..100 {
                let v = query(&ctl, op(serde_json::json!({"operation": "question_list"}))).await.expect("question_list");
                if let Some(first) = v["questions"].as_array().and_then(|a| a.first()) {
                    row = first.clone();
                    break;
                }
                w.run_for(Duration::from_millis(200)).await;
            }
            assert_eq!((row["node"].as_str(), row["type"].as_str()), (Some("home"), Some("single")), "{row}");
            assert_eq!(row["options"], serde_json::json!(["staging", "prod"]), "{row}");
            let id = row["id"].as_str().unwrap().to_string();
            // 不合法的编号与不认识的回答种类在白名单层就被拒，不会变成审批。
            let bad = query(&ctl, op(serde_json::json!({"operation": "question_answer", "node": "home", "id": "../x", "reply": {"kind": "single", "index": 0}}))).await;
            assert_eq!(bad.unwrap_err().code, "invalid_input");
            assert!(serde_json::from_value::<Request>(serde_json::json!({"operation": "question_answer", "node": "home", "id": id, "reply": {"kind": "approve"}})).is_err());
            let v = query(&ctl, op(serde_json::json!({"operation": "question_answer", "node": "home", "id": id, "reply": {"kind": "single", "index": 1}})))
                .await
                .expect("question_answer");
            assert_eq!((v["outcome"].as_str(), v["declined"].as_bool()), (Some("answered"), Some(false)), "{v}");
        };
        let ((code, v, stderr), ()) = tokio::join!(agent, page);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(v["answer"]["labels"], serde_json::json!(["prod"]), "{v}");
    },
}
