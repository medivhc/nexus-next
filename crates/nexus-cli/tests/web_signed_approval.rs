//! 网页通行密钥作为签名审批设备（R172）。功能点见 docs/feature-points/web-node-iteration.md 的 F172-1…5。
//!
//! 浏览器运行的是网页节点核心里页面用的同一份代码（`WebNode::sign_prepare`、`signer_enroll`、
//! `approval_decide_web_signed`）；通行密钥由软件认证器扮演，它产生的 authenticatorData / clientDataJSON / ES256 签名
//! 与真实认证器格式一致（UV、计数器、站点都可以单独改坏）。laptop 是管理设备，home 是 agent 干活的设备。
//! 旧版本目标设备（“需升级该设备”）由 `nexus-web-core` 的 `signer::tests` 覆盖：场景里没有旧版本的常驻程序。

use nexus_core_proto::approval::{Decision, Resolution};
use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Browser, World};
use nexus_wire::{ErrorCode, WebSignPurpose};
use serde_json::Value;
use std::time::Duration;

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

/// 在 laptop 上登记一把通行密钥并用它登录一个浏览器。
async fn logged_in(w: &World, label: &str, auth: &mut SoftAuthenticator, grants: &[&str]) -> Browser {
    let mut args = vec!["web", "enroll", "--label", label];
    for g in grants {
        args.extend(["--grant", g]);
    }
    let v = w.cli_ok("laptop", &args).await;
    let link = v["url"].as_str().expect("应当输出登记链接").to_string();
    w.browser().await.enroll(&link, auth).await.expect("登记应当成功");
    let browser = w.browser().await;
    browser.login(w, &link, auth).await.expect("登录应当成功");
    browser
}

async fn issue(w: &World, label: &str, flags: &[(&str, &str)]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for (flag, value) in flags {
        args.extend([*flag, *value]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

/// 网页上等到 home 出现一张需签名的审批单（最多约 20 秒），返回它的编号。
async fn wait_signed_ticket(w: &World, browser: &Browser) -> String {
    for _ in 0..100 {
        let inbox = browser.inbox().await;
        if let Some(home) = inbox.devices.iter().find(|d| d.node == "home") {
            if let Some(id) = home.signature_required.first() {
                return id.clone();
            }
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("网页收件箱一直没有需签名的审批单");
}

async fn pending(browser: &Browser, id: &str) -> bool {
    browser.inbox().await.devices.iter().filter_map(|d| d.digest.approver.as_ref()).any(|a| a.approvals.iter().any(|t| t.id == id))
}

/// home 审计里审批单 `id` 的裁决事件：(通行密钥, 结局, 原因)。
async fn decide_audit(w: &World, id: &str) -> Vec<(String, String, Option<String>)> {
    let v = w.cli_ok("home", &["audit"]).await;
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["capability"] == "approval.decide" && e["resource"] == format!("home/approval/{id}"))
        .map(|e| {
            (
                e["principal"]["passkey"].as_str().unwrap_or_default().to_string(),
                e["outcome"].as_str().unwrap().to_string(),
                e["reason"].as_str().map(str::to_string),
            )
        })
        .collect()
}

async fn audit(w: &World) -> Vec<Value> {
    w.cli_ok("home", &["audit"]).await["events"].as_array().unwrap().clone()
}

fn denied(r: Result<impl std::fmt::Debug, nexus_wire::WireError>, contains: &str) {
    match r {
        Err(e) => {
            assert_eq!(e.code, ErrorCode::Denied, "{e:?}");
            assert!(e.message.contains(contains), "应当说明「{contains}」：{}", e.message);
        }
        Ok(v) => panic!("应当被拒绝（{contains}），却得到 {v:?}"),
    }
}

scenario! {
    name: web_passkey_enrolls_as_signer_and_signs_tickets,
    covers: "R172",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("home", &["approval", "timeout", "2m"]).await;
        let mut phone = passkey(42);
        let browser = logged_in(&w, "phone", &mut phone, &["approval.*@**", "node.info@**"]).await;

        // F172-1：还没登记。认证器没做用户验证（UV=0）时不能登记，并说明原因。
        assert_eq!(browser.signer_status("home").await.unwrap(), false);
        phone.user_verified = false;
        let r = browser.signer_enroll("home", &mut phone).await;
        let e = r.expect_err("UV=0 不能登记");
        assert!(e.message.contains("用户验证"), "{}", e.message);
        phone.user_verified = true;
        assert_eq!(browser.signer_status("home").await.unwrap(), false);
        // 挑战不是本次登记的（拿裁决挑战的形状随便签）：不能登记。
        let c = browser.sign_prepare("home", WebSignPurpose::Enroll).await.unwrap();
        let bogus = phone.sign(b"not-the-enroll-challenge-at-all!");
        assert!(browser.signer_enroll_with("home", &c, bogus).await.is_err());
        assert_eq!(browser.signer_status("home").await.unwrap(), false);

        browser.signer_enroll("home", &mut phone).await.expect("带 UV 的断言应当能登记");
        assert_eq!(browser.signer_status("home").await.unwrap(), true);
        let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
        assert_eq!((v["signers"][0]["device"].as_str(), v["signers"][0]["kind"].as_str()), (Some("phone"), Some("passkey")), "{v}");
        // 移除后消失，再登记回来。
        browser.signer_remove("home").await.unwrap();
        assert_eq!(browser.signer_status("home").await.unwrap(), false);
        let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
        assert_eq!(v["signers"], serde_json::json!([]), "{v}");
        browser.signer_enroll("home", &mut phone).await.unwrap();
        let events = audit(&w).await;
        assert!(
            events.iter().any(|e| e["capability"] == "approval.signer.enroll" && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"),
            "{events:?}"
        );
        assert!(
            events.iter().any(|e| e["capability"] == "approval.signer.enroll" && e["outcome"] == "deny" && e["principal"]["passkey"] == "phone"),
            "UV=0 的登记尝试也记审计：{events:?}"
        );

        // 另一把有审批授权、但没登记的通行密钥。
        let mut tablet = passkey(43);
        let other = logged_in(&w, "tablet", &mut tablet, &["approval.*@**", "node.info@**"]).await;
        assert_eq!(other.signer_status("home").await.unwrap(), false);

        let cred = issue(&w, "ci", &[("--sign", "term.exec@home")]).await;
        let exec = ["--agent", cred.as_str(), "exec", "home", "--", "echo", "web-signed-ok"];
        let agent = w.cli("home", &exec);
        let page = async {
            let id = wait_signed_ticket(&w, &browser).await;

            // F172-4：没有签名的网页放行仍被拒（R137 不变）。
            denied(browser.approval_decide("home", &id, Decision::Once).await, "需要本人签名确认");
            // 没登记的通行密钥：签名也不接受，拒绝也要签名。
            denied(other.sign_decide("home", &id, Decision::Once, &mut tablet).await, "不是 home 的签名审批设备");
            denied(other.approval_decide("home", &id, Decision::Deny { note: String::new() }).await, "需要本人签名确认");

            // F172-3：UV=0。
            phone.user_verified = false;
            denied(browser.sign_decide("home", &id, Decision::Once, &mut phone).await, "用户验证");
            phone.user_verified = true;
            // 挑战不是本裁决的摘要：取的是“放行一次”的挑战，交的是“限时放行”。
            let purpose = WebSignPurpose::Verdict { id: id.clone(), decision: Decision::Once };
            let c = browser.sign_prepare("home", purpose).await.unwrap();
            let a = phone.sign(&c.challenge);
            denied(browser.approval_decide_web_signed("home", &id, Decision::Ttl { ttl_ms: 600_000 }, &c, a).await, "挑战不是");
            // 签名不符：别的密钥冒用同一个凭据编号。
            let mut thief = passkey(99);
            thief.credential_id = phone.credential_id.clone();
            let c = browser.sign_prepare("home", WebSignPurpose::Verdict { id: id.clone(), decision: Decision::Once }).await.unwrap();
            let a = thief.sign(&c.challenge);
            denied(browser.approval_decide_web_signed("home", &id, Decision::Once, &c, a).await, "签名不符");
            // 签名计数回退（登录、登记之后计数器早已超过 1）。
            phone.fixed_counter = Some(1);
            denied(browser.sign_decide("home", &id, Decision::Once, &mut phone).await, "计数回退");
            phone.fixed_counter = None;
            // 限时放行仍受上限约束（签名审批单默认 24 小时）。
            let r = browser.sign_decide("home", &id, Decision::Ttl { ttl_ms: 25 * 3600 * 1000 }, &mut phone).await;
            assert_eq!(r.expect_err("超过上限").code, ErrorCode::InvalidInput);
            assert!(pending(&browser, &id).await, "被拒的签名都不改变审批单");

            // F172-2：签名放行一次。
            let outcome = browser.sign_decide("home", &id, Decision::Once, &mut phone).await.expect("应当能签名放行");
            assert_eq!(outcome, Resolution::ApprovedOnce);
            id
        };
        let (out, id) = tokio::join!(agent, page);
        assert_eq!((out.code, out.stdout.as_str()), (0, "web-signed-ok\n"), "{}", out.stderr);

        let events = decide_audit(&w, &id).await;
        for reason in ["signature_required", "signer_not_enrolled", "bad_approval_signature"] {
            assert!(events.iter().any(|(_, o, r)| o == "deny" && r.as_deref() == Some(reason)), "{reason}: {events:?}");
        }
        assert!(events.iter().any(|(p, o, _)| p == "phone" && o == "allow"), "签名者是这把通行密钥：{events:?}");
        assert!(events.iter().any(|(p, o, r)| p == "tablet" && o == "deny" && r.as_deref() == Some("signer_not_enrolled")), "{events:?}");

        // F172-2：签名放行 10 分钟。
        let agent = w.cli("home", &exec);
        let page = async {
            let id = wait_signed_ticket(&w, &browser).await;
            let outcome = browser.sign_decide("home", &id, Decision::Ttl { ttl_ms: 600_000 }, &mut phone).await.unwrap();
            assert!(matches!(outcome, Resolution::ApprovedTtl { .. }), "{outcome:?}");
        };
        let (out, ()) = tokio::join!(agent, page);
        assert_eq!(out.code, 0, "{}", out.stderr);

        // F172-4：拒绝不需签名（登记的通行密钥）。
        let cred2 = issue(&w, "ops", &[("--sign", "term.exec@home")]).await;
        let exec2 = ["--agent", cred2.as_str(), "exec", "home", "--", "echo", "never"];
        let agent = w.cli("home", &exec2);
        let page = async {
            let id = wait_signed_ticket(&w, &browser).await;
            let outcome = browser.approval_decide("home", &id, Decision::Deny { note: "不用".into() }).await.expect("拒绝不需签名");
            assert!(matches!(outcome, Resolution::Denied { .. }), "{outcome:?}");
        };
        let (out, ()) = tokio::join!(agent, page);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert!(out.stdout.is_empty());

        // F172-5：agent 凭据（哪怕有通配授权）不能登记或裁决：105，记审计。
        let wild = issue(&w, "wild", &[("--grant", "*@**")]).await;
        let agent = w.cli("home", &exec2);
        let page = async {
            let id = wait_signed_ticket(&w, &browser).await;
            let out = w.cli("home", &["--agent", &wild, "approval", "approve", &id, "--node", "home"]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
            let out = w.cli("home", &["--agent", &wild, "approval", "signer", "ls"]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
            browser.approval_decide("home", &id, Decision::Deny { note: String::new() }).await.unwrap();
        };
        let (out, ()) = tokio::join!(agent, page);
        assert_eq!(out.code, 105, "{}", out.stderr);
        let events = audit(&w).await;
        assert!(
            events.iter().any(|e| e["principal"]["label"] == "wild" && e["capability"] == "approval.decide" && e["outcome"] == "deny"),
            "{events:?}"
        );

        // 名册里撤销这把通行密钥后，登记跟着失效。
        w.cli_ok("laptop", &["web", "revoke", "phone"]).await;
        w.run_for(Duration::from_secs(2)).await;
        let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
        assert_eq!(v["signers"], serde_json::json!([]), "撤销的通行密钥不再列为签名审批设备：{v}");
    },
}
