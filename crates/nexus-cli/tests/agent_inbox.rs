//! agent 收件箱（R140）。功能点见 docs/feature-points/agent-phone.md 的「R140 实现」。
//!
//! 仿真和真实后端共用同一组场景：laptop 是管理设备（默认的审批设备），home 是 agent 干活的成员设备，
//! phone 是普通成员（没有打开审批资格）。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::time::Duration;

async fn issue(w: &World, label: &str, grants: &[&str], asks: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    for a in asks {
        args.extend(["--ask", a]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

async fn as_agent(w: &World, node: &str, cred: &str, args: &[&str]) -> nexus_testkit::Output {
    let mut full = vec!["--agent", cred];
    full.extend_from_slice(args);
    w.cli(node, &full).await
}

/// 在 `device` 上反复读收件箱，直到 `ready` 成立（最多约 20 秒）。
async fn wait_inbox(w: &World, device: &str, what: &str, ready: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    for _ in 0..100 {
        last = w.cli_ok(device, &["inbox"]).await;
        if ready(&last) {
            return last;
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("{device} 的收件箱一直没有{what}：{last}");
}

fn names(list: &Value, key: &str) -> Vec<String> {
    list.as_array().unwrap().iter().map(|v| v[key].as_str().unwrap_or_default().to_string()).collect()
}

/// agent 在 home 上开一个会话（它有这一个会话的授权），离开后会话继续运行。
async fn agent_session(w: &World, cred: &str, name: &str) {
    let t = w.term("laptop", &["--agent", cred, "ssh", "home", "--session", name]).await;
    t.expect_prompt().await;
    t.detach().await;
}

scenario! {
    name: inbox_gathers_approvals_questions_agent_sessions_and_recent_outcomes,
    covers: "R140",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        let cred = issue(&w, "ci", &["term.session.*@home/session/deploy", "human.ask@home"], &["term.exec@home"]).await;
        w.cli_ok("home", &["approval", "timeout", "2m"]).await;

        // 本人开的会话不算 agent 的会话；agent 开的 deploy 出现在收件箱里。
        let mine = w.term("laptop", &["ssh", "home", "--session", "main"]).await;
        mine.expect_prompt().await;
        mine.detach().await;
        agent_session(&w, &cred, "deploy").await;

        let empty = w.cli_ok("laptop", &["inbox"]).await;
        assert!(empty["approvals"].as_array().unwrap().is_empty() && empty["recent"].as_array().unwrap().is_empty(), "{empty}");
        assert_eq!(names(&empty["sessions"], "name"), ["deploy"], "只列出 agent 建立的会话：{empty}");
        let s = &empty["sessions"][0];
        assert_eq!((s["node"].as_str(), s["agent"].as_str()), (Some("home"), Some("ci")), "{s}");

        // 一张待审批单和一个待回答的问题同时出现在收件箱。
        let exec = as_agent(&w, "home", &cred, &["exec", "home", "--reason", "发版", "--", "echo", "ok"]);
        let ask = as_agent(&w, "home", &cred, &["ask-human", "继续部署吗？", "--json"]);
        let page = async {
            let v = wait_inbox(&w, "laptop", "待审批单和问题", |v| {
                !v["approvals"].as_array().unwrap().is_empty() && !v["questions"].as_array().unwrap().is_empty()
            }).await;
            let a = &v["approvals"][0];
            assert_eq!((a["node"].as_str(), a["agent"].as_str(), a["detail"].as_str(), a["reason"].as_str()),
                (Some("home"), Some("ci"), Some("echo ok"), Some("发版")), "{a}");
            let q = &v["questions"][0];
            assert_eq!((q["agent"].as_str(), q["prompt"].as_str()), (Some("ci"), Some("继续部署吗？")), "{q}");

            // 没有审批资格的 phone：看不到单子和问题，说明是哪几台；仍能看到 agent 的会话。
            let p = w.cli_ok("phone", &["inbox"]).await;
            assert!(p["approvals"].as_array().unwrap().is_empty() && p["questions"].as_array().unwrap().is_empty(), "{p}");
            let hidden: Vec<String> = p["notApprover"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
            assert!(hidden.contains(&"home".to_string()) && hidden.contains(&"laptop".to_string()), "{p}");
            assert_eq!(names(&p["sessions"], "name"), ["deploy"], "{p}");

            let id = a["id"].as_str().unwrap().to_string();
            w.cli_ok("laptop", &["approval", "approve", &id]).await;
            let qid = q["id"].as_str().unwrap().to_string();
            w.cli_ok("laptop", &["questions", "answer", &qid, "--yes"]).await;
            (id, qid)
        };
        let (exec, ask, (id, qid)) = tokio::join!(exec, ask, page);
        assert_eq!((exec.code, exec.stdout.as_str()), (0, "ok\n"), "{}", exec.stderr);
        assert_eq!(ask.code, 0, "{}", ask.stderr);

        // 最近的结局：结局与时间，新的在前；不含回答内容。
        let v = wait_inbox(&w, "laptop", "最近的结局", |v| v["recent"].as_array().unwrap().len() >= 2).await;
        assert!(v["approvals"].as_array().unwrap().is_empty() && v["questions"].as_array().unwrap().is_empty(), "{v}");
        let recent = v["recent"].as_array().unwrap();
        let approval = recent.iter().find(|r| r["kind"] == "approval").expect("有审批单的结局");
        assert_eq!((approval["id"].as_str(), approval["outcome"].as_str(), approval["summary"].as_str()),
            (Some(id.as_str()), Some("approved_once"), Some("echo ok")), "{approval}");
        let question = recent.iter().find(|r| r["kind"] == "question").expect("有问题的结局");
        assert_eq!((question["id"].as_str(), question["outcome"].as_str()), (Some(qid.as_str()), Some("answered")), "{question}");
        assert!(question.get("answer").is_none(), "收件箱不带回答内容：{question}");
        let times: Vec<u64> = recent.iter().map(|r| r["at"].as_u64().unwrap()).collect();
        assert!(times.iter().all(|t| *t > 0) && times.windows(2).all(|p| p[0] >= p[1]), "新的在前：{times:?}");
        // phone 看不到 home 的结局。
        let p = w.cli_ok("phone", &["inbox"]).await;
        assert!(p["recent"].as_array().unwrap().iter().all(|r| r["node"] != "home"), "{p}");

        // 文字输出给人看。
        let text = w.cli("laptop", &["inbox"]).await;
        assert!(text.code == 0 && text.stdout.contains("单次放行") && text.stdout.contains("已回答"), "{}", text.stdout);
    },
}

scenario! {
    name: ending_an_agent_session_from_the_inbox_is_audited_and_agents_cannot_read_the_inbox,
    covers: "R140",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["term.session.*@home/session/deploy", "*@**"], &[]).await;
        agent_session(&w, &cred, "deploy").await;
        let v = wait_inbox(&w, "laptop", "agent 的会话", |v| !v["sessions"].as_array().unwrap().is_empty()).await;
        assert_eq!(names(&v["sessions"], "name"), ["deploy"]);

        // 本人从收件箱结束会话：目标设备记审计，会话从收件箱消失。
        w.cli_ok("laptop", &["session", "kill", "home", "deploy"]).await;
        wait_inbox(&w, "laptop", "会话结束", |v| v["sessions"].as_array().unwrap().is_empty()).await;
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "term.session.kill"
                && e["resource"] == "home/session/deploy" && e["peer"] == "laptop" && e["outcome"] == "allow"),
            "{audit}"
        );

        // 本机上的会话由本人在本机结束，同样记审计。
        agent_session(&w, &cred, "deploy").await;
        w.cli_ok("home", &["session", "kill", "home", "deploy"]).await;
        let audit = w.cli_ok("home", &["audit"]).await;
        let kills = audit["events"].as_array().unwrap().iter().filter(|e| e["capability"] == "term.session.kill" && e["outcome"] == "allow").count();
        assert_eq!(kills, 2, "{audit}");

        // 持通配授权的 agent 也不能读本人的收件箱：105，记审计。
        let out = as_agent(&w, "home", &cred, &["inbox"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["principal"]["label"] == "ci" && e["capability"] == "approval.list" && e["outcome"] == "deny"),
            "{audit}"
        );
    },
}

scenario! {
    name: management_page_lists_decides_and_watches_read_only_through_the_whitelisted_ipc,
    covers: "R140",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        use nexus_cli::management::{query_in_dir, Request};
        use nexus_cli::UnixCtl;
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &["term.session.*@home/session/deploy"], &["term.exec@home"]).await;
        let dir = w.data_dir("laptop");
        let ctl = UnixCtl::new(&dir, None);
        // 终端桥按数据目录自己连本机控制通道：用 laptop 的目录。
        let query = |r: Request| query_in_dir(&dir, &ctl, r);
        let op = |v: Value| -> Request { serde_json::from_value(v).expect("management operation") };

        let t = w.term("laptop", &["--agent", &cred, "ssh", "home", "--session", "deploy"]).await;
        t.expect_prompt().await;
        t.send("echo inbox-$((40+2))\r").await;
        t.expect_line("inbox-42").await;
        t.detach().await;

        let agent = as_agent(&w, "home", &cred, &["exec", "home", "--", "echo", "ok"]);
        let page = async {
            let mut row = Value::Null;
            for _ in 0..100 {
                let v = query(op(serde_json::json!({"operation": "inbox_list"}))).await.expect("inbox_list");
                if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
                    assert_eq!(names(&v["sessions"], "name"), ["deploy"], "{v}");
                    row = first.clone();
                    break;
                }
                w.run_for(Duration::from_millis(200)).await;
            }
            let id = row["id"].as_str().expect("出现审批单").to_string();
            // 白名单只接受三种裁决；自定时长、记住拒绝、不合法编号都被拒。
            assert!(serde_json::from_value::<Request>(serde_json::json!({"operation": "inbox_decide", "node": "home", "id": id, "decision": {"kind": "ttl", "ttl_ms": 86400000}})).is_err());
            let bad = query(op(serde_json::json!({"operation": "inbox_decide", "node": "home", "id": "../x", "decision": {"kind": "once"}}))).await;
            assert_eq!(bad.unwrap_err().code, "invalid_input");
            let v = query(op(serde_json::json!({"operation": "inbox_decide", "node": "home", "id": id, "decision": {"kind": "ttl"}})))
                .await
                .expect("inbox_decide");
            assert_eq!(v["outcome"], "approved_ttl", "{v}");
        };
        let (out, ()) = tokio::join!(agent, page);
        assert_eq!((out.code, out.stdout.as_str()), (0, "ok\n"), "{}", out.stderr);

        // 只读查看：读得到会话输出，按键和尺寸都被拒。
        let opened = query(op(serde_json::json!({"operation": "terminal_watch", "device": "home", "session": "deploy"}))).await.expect("terminal_watch");
        assert_eq!(opened["readOnly"], true);
        let handle = opened["handle"].as_str().unwrap().to_string();
        let mut seen = String::new();
        for _ in 0..20 {
            let read = query(op(serde_json::json!({"operation": "terminal_read", "handle": handle, "wait_ms": 1000}))).await.expect("terminal_read");
            if let Some(data) = read["data"].as_str() {
                seen.push_str(&String::from_utf8_lossy(&decode(data)));
            }
            if seen.contains("inbox-42") {
                break;
            }
        }
        assert!(seen.contains("inbox-42"), "只读查看看得到之前的输出：{seen:?}");
        let input = query(op(serde_json::json!({"operation": "terminal_input", "handle": handle, "data": "touch x\r"}))).await;
        assert_eq!(input.unwrap_err().code, "read_only");
        let resize = query(op(serde_json::json!({"operation": "terminal_resize", "handle": handle, "cols": 20, "rows": 5}))).await;
        assert_eq!(resize.unwrap_err().code, "read_only");
        query(op(serde_json::json!({"operation": "terminal_close", "handle": handle}))).await.expect("terminal_close");
        let gone = query(op(serde_json::json!({"operation": "terminal_watch", "device": "home", "session": "nope"}))).await;
        assert_eq!(gone.unwrap_err().code, "session_ended", "只读查看不新建会话");

        let v = query(op(serde_json::json!({"operation": "inbox_list"}))).await.expect("inbox_list");
        assert_eq!(v["recent"][0]["outcome"], "approved_ttl", "{v}");
    },
}

fn decode(text: &str) -> Vec<u8> {
    let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let values: Vec<u32> = text.bytes().filter(|&b| b != b'=').filter_map(|b| table.iter().position(|&t| t == b).map(|p| p as u32)).collect();
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let n = chunk.iter().enumerate().fold(0, |n, (i, v)| n | (v << (18 - 6 * i)));
        for i in 0..chunk.len().saturating_sub(1) {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    out
}
