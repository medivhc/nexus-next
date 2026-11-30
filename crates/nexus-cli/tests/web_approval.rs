//! 网页节点上的随需审批（M12.2）。功能点见 docs/feature-points/M12.2.md。

use nexus_core_proto::approval::{Decision, Resolution};
use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Browser, World};
use nexus_wire::{ApprovalInfo, ErrorCode};
use serde_json::Value;
use std::time::Duration;

fn phone_passkey() -> SoftAuthenticator {
    SoftAuthenticator::new([42; 32], "bewith.link", "https://bewith.link")
}

/// 在 laptop 上登记一把通行密钥并用它登录一个浏览器。
async fn logged_in(w: &World, label: &str, grants: &[&str]) -> Browser {
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    let mut auth = phone_passkey();
    w.browser().await.enroll(&link, &auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, &mut auth).await.expect("登录应当成功");
    browser
}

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

/// 在网页上等到出现一张审批单（最多约 20 秒）。
async fn wait_on_web(w: &World, browser: &Browser) -> ApprovalInfo {
    for _ in 0..100 {
        let (list, _unreachable) = browser.approvals().await;
        if let Some(first) = list.into_iter().next() {
            return first;
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("网页上一直没有出现审批单");
}

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

async fn audit(w: &World, node: &str) -> Vec<Value> {
    w.cli_ok(node, &["audit"]).await["events"].as_array().unwrap().clone()
}

scenario! {
    name: web_login_with_approval_grant_approves_once,
    covers: "R96",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let browser = logged_in(&w, "phone", &["approval.*@**", "node.info@**"]).await;
        let cred = issue(&w, "ci", &[], &["term.exec@home"]).await;

        let args = ["--agent", &cred, "exec", "home", "--reason", "部署", "--", "echo", "ok"];
        let agent = w.cli("laptop", &args);
        let approver = async {
            let a = wait_on_web(&w, &browser).await;
            assert_eq!(
                (a.node.as_str(), a.agent_label.as_str(), a.capability.as_str(), a.resource.as_str()),
                ("home", "ci", "term.exec", "home"),
                "{a:?}"
            );
            assert_eq!((a.detail.as_str(), a.reason.as_deref()), ("echo ok", Some("部署")), "{a:?}");
            let outcome = browser.approval_decide(&a.node, &a.id, Decision::Once).await.expect("应当能放行");
            assert_eq!(outcome, Resolution::ApprovedOnce);
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "ok\n"), "{}", out.stderr);

        // 裁决记在目标设备的审计里，主体是这把通行密钥。
        let events = audit(&w, "home").await;
        assert!(
            events.iter().any(|e| e["capability"] == "approval.decide" && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"),
            "{events:?}"
        );
    },
}

scenario! {
    name: web_denial_carries_its_note_and_first_decision_wins,
    covers: "R96, R98",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let browser = logged_in(&w, "phone", &["approval.*@home/**"]).await;
        let cred = issue(&w, "ci", &[], &["term.exec@home"]).await;

        let args = ["--agent", &cred, "exec", "home", "--", "echo", "ok"];
        let agent = w.cli("laptop", &args);
        let approver = async {
            let a = wait_on_web(&w, &browser).await;
            let outcome = browser.approval_decide(&a.node, &a.id, Decision::Deny { note: "先跑单测".into() }).await.unwrap();
            assert_eq!(outcome, Resolution::Denied { note: "先跑单测".into() });
            a.id
        };
        let (out, id) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        let e = error_line(&out.stderr);
        assert_eq!((e["error"].as_str(), e["note"].as_str()), (Some("denied_by_user"), Some("先跑单测")), "{e}");

        // 第一个裁决已经生效：管理设备再裁决是状态冲突，网页上也一样。
        let again = w.cli("laptop", &["approval", "approve", &id, "--node", "home"]).await;
        assert_eq!(again.code, 106, "{}", again.stderr);
        let again = browser.approval_decide("home", &id, Decision::Once).await.unwrap_err();
        assert_eq!(again.code, ErrorCode::InvalidState, "{again:?}");
    },
}

scenario! {
    name: web_login_without_approval_grant_cannot_decide,
    covers: "R96, R99",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let browser = logged_in(&w, "kiosk", &[]).await;
        w.cli_ok("home", &["approval", "timeout", "30s"]).await;
        let cred = issue(&w, "ci", &[], &["term.exec@home"]).await;

        let args = ["--agent", &cred, "exec", "home", "--", "echo", "ok"];
        let agent = w.cli("laptop", &args);
        let checks = async {
            // 管理设备看得到这张单子，网页登录看不到也裁决不了。
            let mut id = None;
            for _ in 0..100 {
                let v = w.cli_ok("laptop", &["approval", "ls", "--node", "home"]).await;
                if let Some(a) = v["approvals"].as_array().and_then(|a| a.first()) {
                    id = a["id"].as_str().map(str::to_string);
                    break;
                }
                w.run_for(Duration::from_millis(200)).await;
            }
            let id = id.expect("home 上应当有审批单");
            let (list, _) = browser.approvals().await;
            assert!(list.is_empty(), "没有审批授权的网页登录不应看到审批单：{list:?}");
            assert_eq!(browser.approval_list("home").await.unwrap_err().code, ErrorCode::Denied);
            let denied = browser.approval_decide("home", &id, Decision::Once).await.unwrap_err();
            assert_eq!(denied.code, ErrorCode::Denied, "{denied:?}");
            // 单子仍待裁决，由管理设备拒绝收尾。
            w.cli_ok("laptop", &["approval", "deny", &id, "--node", "home"]).await;
        };
        let (out, ()) = tokio::join!(agent, checks);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied_by_user");

        let events = audit(&w, "home").await;
        assert!(
            events.iter().any(|e| e["reason"] == "not_approver" && e["principal"]["passkey"] == "kiosk"),
            "{events:?}"
        );
        // 被拒的“列出”不记审计：页面每隔几秒问遍各设备，记下来会刷屏。
        assert!(
            !events.iter().any(|e| e["capability"] == "approval.list" && e["principal"]["passkey"] == "kiosk"),
            "{events:?}"
        );
    },
}
