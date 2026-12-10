//! 网页收件箱（R171）。功能点见 docs/feature-points/web-node-iteration.md 的「R171 网页收件箱」（F171-1…6）。
//!
//! 浏览器运行的是网页节点核心里页面用的同一份代码（`WebNode::inbox`、`watch_session`、`session_kill`）。
//! laptop 是管理设备（登记通行密钥、签发 agent 凭据），home 是 agent 干活的设备。
//! F171-6（旧版本目标设备）由 `nexus-web-core` 的 `inbox::tests` 覆盖：场景里没有旧版本的常驻程序。

use nexus_core_proto::approval::{Decision, Resolution};
use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Browser, World};
use nexus_web_core::WebInbox;
use serde_json::Value;
use std::time::Duration;

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

/// 在 laptop 上登记一把通行密钥并用它登录一个浏览器。
async fn logged_in(w: &World, label: &str, seed: u8, grants: &[&str]) -> Browser {
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    let mut auth = passkey(seed);
    w.browser().await.enroll(&link, &auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

async fn issue(w: &World, label: &str, flags: &[(&str, &str)]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for (flag, value) in flags {
        args.extend([*flag, *value]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

/// agent 在 home 上开一个会话（它有这一个会话的授权），离开后会话继续运行。
async fn agent_session(w: &World, cred: &str, name: &str) {
    let t = w.term("laptop", &["--agent", cred, "ssh", "home", "--session", name]).await;
    t.expect_prompt().await;
    t.detach().await;
}

/// 在网页上反复读收件箱，直到 `ready` 成立（最多约 20 秒）。
async fn wait_inbox(w: &World, browser: &Browser, what: &str, ready: impl Fn(&WebInbox) -> bool) -> WebInbox {
    let mut last = WebInbox::default();
    for _ in 0..100 {
        last = browser.inbox().await;
        if ready(&last) {
            return last;
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("网页收件箱一直没有{what}：{last:?}");
}

fn approvals(inbox: &WebInbox) -> Vec<&nexus_wire::ApprovalInfo> {
    inbox.devices.iter().filter_map(|d| d.digest.approver.as_ref()).flat_map(|a| a.approvals.iter()).collect()
}

fn sessions(inbox: &WebInbox) -> Vec<(String, String)> {
    inbox.devices.iter().flat_map(|d| d.digest.sessions.iter()).map(|s| (s.node.clone(), s.name.clone())).collect()
}

async fn audit(w: &World, node: &str) -> Vec<Value> {
    w.cli_ok(node, &["audit"]).await["events"].as_array().unwrap().clone()
}

scenario! {
    name: web_inbox_decides_tickets_watches_read_only_and_ends_agent_sessions,
    covers: "R171",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let browser = logged_in(&w, "phone", 42, &["approval.*@**", "term.session.*@**", "node.info@**"]).await;
        let cred = issue(&w, "ci", &[("--grant", "term.session.*@home/session/deploy"), ("--ask", "term.exec@home")]).await;
        w.cli_ok("home", &["approval", "timeout", "2m"]).await;
        agent_session(&w, &cred, "deploy").await;

        // F171-1：命中 ask 的单子出现在网页收件箱，放行一次后结局进“最近的裁决”。agent 的会话也在。
        let args = ["--agent", cred.as_str(), "exec", "home", "--reason", "发版", "--", "echo", "ok"];
        let exec = w.cli("home", &args);
        let page = async {
            let inbox = wait_inbox(&w, &browser, "待审批单", |i| !approvals(i).is_empty()).await;
            assert!(inbox.unreachable.is_empty() && inbox.outdated.is_empty(), "{inbox:?}");
            let a = approvals(&inbox)[0].clone();
            assert_eq!((a.node.as_str(), a.agent_label.as_str(), a.detail.as_str()), ("home", "ci", "echo ok"), "{a:?}");
            let home = inbox.devices.iter().find(|d| d.node == "home").unwrap();
            assert!(home.signature_required.is_empty(), "普通 ask 单不需要签名：{home:?}");
            assert_eq!(sessions(&inbox), [("home".to_string(), "deploy".to_string())], "只列出 agent 建立的会话：{inbox:?}");
            assert_eq!(home.digest.sessions[0].agent_label, "ci");
            let outcome = browser.approval_decide("home", &a.id, Decision::Once).await.expect("应当能放行");
            assert_eq!(outcome, Resolution::ApprovedOnce);
            a.id
        };
        let (exec, id) = tokio::join!(exec, page);
        assert_eq!((exec.code, exec.stdout.as_str()), (0, "ok\n"), "{}", exec.stderr);
        let inbox = wait_inbox(&w, &browser, "最近的裁决", |i| {
            i.devices.iter().filter_map(|d| d.digest.approver.as_ref()).any(|a| a.recent.iter().any(|r| r.id == id))
        }).await;
        let recent: Vec<_> = inbox.devices.iter().filter_map(|d| d.digest.approver.as_ref()).flat_map(|a| a.recent.iter()).collect();
        let r = recent.iter().find(|r| r.id == id).unwrap();
        assert_eq!((r.kind.as_str(), r.outcome.as_str(), r.summary.as_str()), ("approval", "approved_once", "echo ok"), "{r:?}");
        assert!(approvals(&inbox).is_empty(), "{inbox:?}");

        // F171-3：只读查看收到输出，但按键和尺寸变化不发给会话。
        let size = inbox.devices.iter().find(|d| d.node == "home").unwrap().digest.sessions[0].size;
        let watch = browser.watch("home", "deploy", size).await.expect("应当能只读查看");
        watch.send("echo leaked-marker\r").await;
        watch.resize(nexus_wire::Size { cols: size.cols + 7, rows: size.rows + 3 }).await;
        let owner = w.term("laptop", &["ssh", "home", "--session", "deploy"]).await;
        owner.send("echo seen-marker\r").await;
        watch.expect_line("seen-marker").await;
        assert!(!watch.screen().contains("leaked"), "只读查看不应发出按键：\n{}", watch.screen());
        owner.detach().await;
        let now = browser.inbox().await;
        let s = &now.devices.iter().find(|d| d.node == "home").unwrap().digest.sessions[0];
        assert_ne!(s.size, nexus_wire::Size { cols: size.cols + 7, rows: size.rows + 3 }, "只读查看不改变会话的尺寸");
        // 只读查看不新建会话。
        assert!(browser.watch("home", "nosuch", size).await.is_err(), "只读查看不应新建会话");
        assert!(!w.cli_ok("home", &["session", "ls", "home"]).await.to_string().contains("nosuch"));

        // 结束：会话结束，只读查看随之结束，目标设备审计记下这把通行密钥。
        browser.session_kill("home", "deploy").await.expect("应当能结束会话");
        wait_inbox(&w, &browser, "会话结束", |i| sessions(i).is_empty()).await;
        watch.wait_exit().await;
        let events = audit(&w, "home").await;
        assert!(
            events.iter().any(|e| e["capability"] == "term.session.kill" && e["resource"] == "home/session/deploy"
                && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"),
            "{events:?}"
        );

        // F171-5：持通配授权的 agent 也不能读收件箱：105，记审计。
        let wild = issue(&w, "wild", &[("--grant", "*@**")]).await;
        let out = w.cli("home", &["--agent", &wild, "inbox"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let events = audit(&w, "home").await;
        assert!(
            events.iter().any(|e| e["principal"]["label"] == "wild" && e["capability"] == "approval.list" && e["outcome"] == "deny"),
            "{events:?}"
        );
    },
}

scenario! {
    name: web_inbox_without_approval_grant_shows_only_permitted_agent_sessions,
    covers: "R171",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let cred = issue(&w, "ci", &[("--grant", "term.session.*@home/session/*"), ("--ask", "term.exec@home")]).await;
        w.cli_ok("home", &["approval", "timeout", "2m"]).await;
        agent_session(&w, &cred, "deploy").await;
        agent_session(&w, &cred, "build").await;
        // F171-2：只有终端授权的通行密钥，另一把只能看 build 会话。
        let term_only = logged_in(&w, "tablet", 43, &["term.session.*@**", "node.info@**"]).await;
        let build_only = logged_in(&w, "kiosk", 44, &["term.session.list@home", "term.session.attach@home/session/build"]).await;
        let approver = logged_in(&w, "phone", 42, &["approval.*@**"]).await;

        let args = ["--agent", cred.as_str(), "exec", "home", "--", "echo", "ok"];
        let exec = w.cli("home", &args);
        let page = async {
            let seen = wait_inbox(&w, &approver, "待审批单", |i| !approvals(i).is_empty()).await;
            // 只有审批授权：看得到单子，看不到 agent 会话。
            assert!(sessions(&seen).is_empty(), "{seen:?}");

            let inbox = term_only.inbox().await;
            assert!(inbox.devices.iter().all(|d| d.digest.approver.is_none()), "没有审批授权：看不到单子、问题和结局：{inbox:?}");
            let mut names = sessions(&inbox);
            names.sort();
            assert_eq!(names, [("home".into(), "build".into()), ("home".into(), "deploy".into())], "{inbox:?}");
            // 与 `SessionList` 同一判定、同样按会话授权过滤：收件箱里的会话就是这把通行密钥列得出的 agent 会话。
            let narrow = build_only.inbox().await;
            let listed = build_only.session_ls("home").await.expect("有列出会话的授权");
            let mut agent_listed: Vec<(String, String)> =
                listed.into_iter().filter(|n| n == "build" || n == "deploy").map(|n| ("home".to_string(), n)).collect();
            agent_listed.sort();
            let mut got = sessions(&narrow);
            got.sort();
            assert_eq!(got, agent_listed, "{narrow:?}");
            assert_eq!(got, [("home".to_string(), "build".to_string())], "只看得到授权内的会话：{narrow:?}");
            assert!(narrow.devices.iter().all(|d| d.digest.approver.is_none()));

            let id = approvals(&seen)[0].id.clone();
            approver.approval_decide("home", &id, Decision::Deny { note: "先别".into() }).await.unwrap();
        };
        let (exec, ()) = tokio::join!(exec, page);
        assert_eq!(exec.code, 105, "{}", exec.stderr);
        // 结局也看不到。
        let inbox = term_only.inbox().await;
        assert!(inbox.devices.iter().all(|d| d.digest.approver.is_none()), "{inbox:?}");
        // 没有审批授权时也不能结束不在授权内的会话。
        assert!(build_only.session_kill("home", "deploy").await.is_err());
    },
}

scenario! {
    name: web_inbox_marks_signed_tickets_and_hides_per_call_sensor_tickets,
    covers: "R171",
    nodes: ["laptop", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["phone"]).await;
        let browser = logged_in(&w, "web", 42, &["approval.*@**"]).await;
        w.cli_ok("phone", &["approval", "timeout", "20s"]).await;
        // F171-4：需签名单出现但标为需签名；按次传感器单不出现。
        let signer = issue(&w, "ci", &[("--sign", "term.exec@phone")]).await;
        let cam = issue(&w, "cam", &[("--grant", "sensor.*@phone")]).await;
        w.cli_ok("phone", &["sensor", "set", "location", "on", "--allow", "cam"]).await;
        w.cli_ok("phone", &["sensor", "host", "poll", "--available", "location"]).await;

        let signed_args = ["--agent", signer.as_str(), "exec", "phone", "--", "echo", "signed"];
        let sensor_args = ["--agent", cam.as_str(), "sensor", "capture", "phone", "location", "--json"];
        let signed = w.cli("laptop", &signed_args);
        let sensor = w.cli("laptop", &sensor_args);
        let page = async {
            // phone 本机看得到两张单子。
            let mut local = Value::Null;
            for _ in 0..100 {
                w.cli_ok("phone", &["sensor", "host", "poll", "--available", "location"]).await;
                local = w.cli_ok("phone", &["approval", "ls"]).await;
                if local["approvals"].as_array().unwrap().len() == 2 {
                    break;
                }
                w.run_for(Duration::from_millis(200)).await;
            }
            let local = local["approvals"].as_array().unwrap().clone();
            assert_eq!(local.len(), 2, "{local:?}");
            let signed_id = local.iter().find(|a| a["capability"] == "term.exec").unwrap()["id"].as_str().unwrap().to_string();
            let sensor_id = local.iter().find(|a| a["capability"] == "sensor.location").unwrap()["id"].as_str().unwrap().to_string();

            let inbox = browser.inbox().await;
            let phone = inbox.devices.iter().find(|d| d.node == "phone").expect("phone 应当出现");
            let ids: Vec<&str> = approvals(&inbox).iter().map(|a| a.id.as_str()).collect();
            assert_eq!(ids, [signed_id.as_str()], "按次传感器单不出现：{inbox:?}");
            assert_eq!(phone.signature_required, std::slice::from_ref(&signed_id), "需签名单要标出：{inbox:?}");
            // 网页放行不了需签名单。
            let refused = browser.approval_decide("phone", &signed_id, Decision::Once).await.unwrap_err();
            assert!(refused.message.contains("签名"), "{refused:?}");
            // 收尾：本人在手机上拒绝传感器单；需签名单等它超时。
            w.cli_ok("phone", &["approval", "deny", &sensor_id]).await;
            sensor_id
        };
        let (signed, sensor, sensor_id) = tokio::join!(signed, sensor, page);
        assert_ne!(signed.code, 0, "{}", signed.stdout);
        assert_eq!(sensor.code, 105, "{}", sensor.stderr);
        // 按次单的结局也不出现在网页的最近裁决里。
        let inbox = browser.inbox().await;
        let recent: Vec<_> = inbox.devices.iter().filter_map(|d| d.digest.approver.as_ref()).flat_map(|a| a.recent.iter()).collect();
        assert!(recent.iter().all(|r| r.id != sensor_id), "{recent:?}");
    },
}
