//! 生物识别确认的硬件签名审批（R137）与 Vault 秘密按本人签名释放（R138）。
//! 功能点见 docs/feature-points/agent-phone.md 的「R137、R138 实现」。
//!
//! 真实的签名审批设备是手机（Android Keystore + 强生物识别）；这里的 phone 用软件密钥扮演它
//! （`approval signer enroll --soft-key`、`approval approve --sign-key`），目标设备 home 要先打开
//! “允许软件密钥（仅测试）”。签名内容、验签、审计与手机完全相同。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("输出不是合法的 JSON（{e}）：{text:?}"))
}

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

/// 写一个软件密钥文件（32 字节种子的十六进制），返回路径。
fn key_file(tag: &str, seed: u8) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nexus-signed-approval-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("key-{seed}.hex"));
    let hex: String = std::iter::repeat_n(format!("{seed:02x}"), 32).collect();
    // 同一场景的 sim 与 real 测试在同一进程里并行、写同名文件（内容相同）：先写临时文件再改名，
    // 免得一边截断重写时另一边正好读到空内容。路径保持确定，仿真的事件轨迹不受影响。
    let tmp = dir.join(format!("key-{seed}.hex.{:?}", std::thread::current().id()));
    std::fs::write(&tmp, hex).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    path
}

async fn issue(w: &World, label: &str, flags: &[(&str, &str)]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for (flag, value) in flags {
        args.extend([*flag, *value]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

/// 在 `approver` 上等到 home 出现一张审批单（最多约 20 秒），返回它。
async fn wait_for_approval(w: &World, approver: &str) -> Value {
    for _ in 0..100 {
        let v = w.cli_ok(approver, &["approval", "ls", "--node", "home"]).await;
        if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("{approver} 上一直没有出现审批单");
}

/// home 的审计里审批单 `id` 的裁决事件：(谁, 结局, 原因)。
async fn decide_audit(w: &World, id: &str) -> Vec<(String, String, Option<String>)> {
    let v = w.cli_ok("home", &["audit"]).await;
    v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["capability"] == "approval.decide" && e["resource"] == format!("home/approval/{id}"))
        .map(|e| (e["peer"].as_str().unwrap_or_default().to_string(), e["outcome"].as_str().unwrap().to_string(), e["reason"].as_str().map(str::to_string)))
        .collect()
}

/// 三台设备：laptop 管理设备，home 是 agent 所在的目标设备，phone 是 home 的审批设备、扮演签名审批设备。
async fn setup(w: &World) {
    w.network("laptop", &["home", "phone"]).await;
    w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;
}

scenario! {
    name: signed_ticket_only_accepts_an_enrolled_signers_valid_signature,
    covers: "R137",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let phone_key = key_file("a", 7);
        let thief_key = key_file("a", 9);
        let cred = issue(&w, "ci", &[("--sign", "term.exec@home")]).await;
        let phone_key_arg = phone_key.to_str().unwrap().to_string();

        // 默认不接受软件密钥登记：登记失败并说明原因。
        let out = w.cli("phone", &["approval", "signer", "enroll", "--soft-key", &phone_key_arg, "--node", "home", "--json"]).await;
        assert_ne!(out.code, 0, "{}", out.stdout);
        assert!(out.stdout.contains("不接受软件密钥"), "{}", out.stdout);
        let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
        assert_eq!(v["signers"], serde_json::json!([]), "{v}");
        assert_eq!(v["allow_software"], false);
        w.cli_ok("home", &["approval", "signer", "allow-software", "on"]).await;

        let exec = ["--agent", cred.as_str(), "exec", "home", "--", "echo", "signed-ok"];
        let agent = w.cli("home", &exec);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            assert_eq!((a["capability"].as_str(), a["signature_required"].as_bool()), (Some("term.exec"), Some(true)), "{a}");
            let id = a["id"].as_str().unwrap().to_string();

            // 没有签名的裁决：审批设备的命令行（旧客户端同理）、管理设备都不被接受，单子还在等。
            for (who, args) in [("phone", vec!["approval", "approve", &id, "--node", "home"]), ("laptop", vec!["approval", "approve", &id])] {
                let out = w.cli(who, &args).await;
                assert_eq!(out.code, 105, "{who}: {}", out.stderr);
                assert!(error_line(&out.stderr)["message"].as_str().unwrap().contains("需要本人签名确认"), "{}", out.stderr);
            }
            // 还没登记就签名：拒绝。
            let out = w.cli("phone", &["approval", "approve", &id, "--node", "home", "--sign-key", &phone_key_arg]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
            assert!(out.stderr.contains("不是 home 的签名审批设备"), "{}", out.stderr);

            let v = w.cli_ok("phone", &["approval", "signer", "enroll", "--soft-key", &phone_key_arg, "--node", "home"]).await;
            assert_eq!(v["results"][0]["ok"], true, "{v}");
            let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
            assert_eq!((v["signers"][0]["device"].as_str(), v["signers"][0]["kind"].as_str()), (Some("phone"), Some("software")), "{v}");

            // 别的密钥签的（签名不符）：拒绝。
            let out = w.cli("phone", &["approval", "approve", &id, "--node", "home", "--sign-key", thief_key.to_str().unwrap()]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
            assert!(out.stderr.contains("签名不符"), "{}", out.stderr);
            // 签名审批单的限时放行默认上限 24 小时。
            let out = w.cli("phone", &["approval", "approve", &id, "--node", "home", "--ttl", "25h", "--sign-key", &phone_key_arg]).await;
            assert_eq!(out.code, 107, "{}", out.stderr);

            let v = w.cli_ok("phone", &["approval", "approve", &id, "--node", "home", "--sign-key", &phone_key_arg]).await;
            assert_eq!((v["outcome"].as_str(), v["signed"].as_bool()), (Some("approved_once"), Some(true)), "{v}");
            // 第一个有效裁决生效：单子不再列出，再签一次找不到它。
            let out = w.cli("phone", &["approval", "approve", &id, "--node", "home", "--sign-key", &phone_key_arg]).await;
            assert_eq!(out.code, 109, "{}", out.stderr);
            id
        };
        let (out, id) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "signed-ok\n"), "{}", out.stderr);

        // 审计：每次被拒的裁决都有记录，原因分明；最后是 phone 的签名放行。
        let events = decide_audit(&w, &id).await;
        for reason in ["signature_required", "signer_not_enrolled", "bad_approval_signature"] {
            assert!(events.iter().any(|(_, o, r)| o == "deny" && r.as_deref() == Some(reason)), "{reason}: {events:?}");
        }
        assert!(events.iter().any(|(p, o, _)| p == "phone" && o == "allow"), "{events:?}");
        assert!(events.iter().any(|(p, o, r)| p == "laptop" && o == "deny" && r.as_deref() == Some("signature_required")), "{events:?}");
        let v = w.cli_ok("home", &["audit"]).await;
        assert!(
            v["events"].as_array().unwrap().iter().any(|e| e["capability"] == "approval.signer.enroll" && e["peer"] == "phone" && e["outcome"] == "allow"),
            "{v}"
        );

        // 普通的 ask 不受影响：管理设备照样能放行。
        let cred2 = issue(&w, "ops", &[("--ask", "term.exec@home")]).await;
        let args = ["--agent", cred2.as_str(), "exec", "home", "--", "echo", "plain"];
        let agent = w.cli("home", &args);
        let approver = async {
            let a = wait_for_approval(&w, "laptop").await;
            assert_eq!(a["signature_required"], false, "{a}");
            w.cli_ok("laptop", &["approval", "approve", a["id"].as_str().unwrap()]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 0, "{}", out.stderr);

        // 移除登记（模拟生物识别变化后密钥失效）：旧密钥再签名也不被接受，要重新登记。
        w.cli_ok("phone", &["approval", "signer", "unenroll", "--node", "home"]).await;
        let v = w.cli_ok("home", &["approval", "signer", "ls"]).await;
        assert_eq!(v["signers"], serde_json::json!([]), "{v}");
        w.cli_ok("home", &["approval", "timeout", "3s"]).await;
        let agent = w.cli("home", &exec);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            let out = w.cli("phone", &["approval", "approve", a["id"].as_str().unwrap(), "--node", "home", "--sign-key", &phone_key_arg]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "超时按拒绝：{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout");
        assert!(out.stdout.is_empty());

        // agent 不能登记、列出或提交签名裁决。
        let out = w.cli("home", &["--agent", cred.as_str(), "approval", "signer", "ls"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let out = w.cli("home", &["--agent", cred.as_str(), "approval", "signer", "enroll", "--soft-key", &phone_key_arg]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
    },
}

scenario! {
    name: signed_vault_entry_is_released_only_after_each_signed_approval,
    covers: "R138",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        setup(&w).await;
        let key = key_file("b", 11);
        let key_arg = key.to_str().unwrap().to_string();
        w.cli_ok("home", &["approval", "signer", "allow-software", "on"]).await;
        w.cli_ok("phone", &["approval", "signer", "enroll", "--soft-key", &key_arg, "--node", "home"]).await;

        let v = w.cli_ok("laptop", &["vault", "put", "openai", "--value", "sk-signed-999", "--device", "home", "--signed", "--max-ttl", "10m"]).await;
        assert_eq!(v["version"], 1, "{v}");
        // home 收到的条目带着策略。
        let v = w.cli_ok("home", &["vault", "ls"]).await;
        assert_eq!((v["entries"][0]["signed_release"].as_bool(), v["entries"][0]["max_ttl_ms"].as_u64()), (Some(true), Some(600_000)), "{v}");

        // agent 有允许授权也要签名放行。
        let cred = issue(&w, "it", &[("--grant", "vault.read@home/vault/openai")]).await;
        let get = ["--agent", cred.as_str(), "vault", "get", "openai"];
        let agent = w.cli("home", &get);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            assert_eq!((a["capability"].as_str(), a["resource"].as_str()), (Some("vault.read"), Some("home/vault/openai")), "{a}");
            assert_eq!((a["signature_required"].as_bool(), a["max_ttl_ms"].as_u64()), (Some(true), Some(600_000)), "{a}");
            // 没有签名的放行不被接受。
            let out = w.cli("laptop", &["approval", "approve", a["id"].as_str().unwrap()]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
            w.cli_ok("phone", &["approval", "approve", a["id"].as_str().unwrap(), "--node", "home", "--sign-key", &key_arg]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "sk-signed-999\n"), "{}", out.stderr);

        // 单次放行不留下放行：再读又要签名。签名拒绝时不输出任何秘密内容。
        let agent = w.cli("home", &get);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            w.cli_ok("phone", &["approval", "deny", a["id"].as_str().unwrap(), "--node", "home", "--note", "不用", "--sign-key", &key_arg]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "denied_by_user");
        assert!(!out.stdout.contains("sk-signed") && !out.stderr.contains("sk-signed"));

        // nexus run --secret：验签失败、超时都不启动程序，返回结构化错误。
        w.cli_ok("home", &["approval", "timeout", "2s"]).await;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let marker = std::env::temp_dir().join(format!("nexus-signed-run-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let script = format!("touch {}; echo started", marker.display());
        // 仿真里不启动真实进程：程序名不存在，一旦启动就会失败（退出码不是 105）。
        let program: [&str; 3] = if w.is_sim() { ["nexus-test-program-that-does-not-exist", "-c", ""] } else { ["sh", "-c", script.as_str()] };
        let run = ["--agent", cred.as_str(), "run", "--secret", "KEY=vault:openai", "--", program[0], program[1], program[2]];
        let agent = w.cli("home", &run);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            let bad = key_file("b", 13);
            let out = w.cli("phone", &["approval", "approve", a["id"].as_str().unwrap(), "--node", "home", "--sign-key", bad.to_str().unwrap()]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout", "{}", out.stderr);
        assert!(!out.stdout.contains("started") && !marker.exists(), "程序不应启动");
        w.cli_ok("home", &["approval", "timeout", "45s"]).await;

        // 限时放行不超过条目上限（10 分钟）；上限内的签名限时放行之后的读取直接释放。
        // 仿真里用 vault get 触发同一个签名放行，真实后端用 nexus run 确认程序启动。
        let agent = w.cli("home", if w.is_sim() { &get[..] } else { &run[..] });
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            let id = a["id"].as_str().unwrap();
            let out = w.cli("phone", &["approval", "approve", id, "--node", "home", "--ttl", "11m", "--sign-key", &key_arg]).await;
            assert_eq!(out.code, 107, "{}", out.stderr);
            w.cli_ok("phone", &["approval", "approve", id, "--node", "home", "--ttl", "10m", "--sign-key", &key_arg]).await;
        };
        let (out, ()) = tokio::join!(agent, approver);
        let expected = if w.is_sim() { "sk-signed-999\n" } else { "started\n" };
        assert_eq!((out.code, out.stdout.as_str()), (0, expected), "{}", out.stderr);
        let out = w.cli("home", &get).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "sk-signed-999\n"), "签名限时放行期内：{}", out.stderr);
        let _ = std::fs::remove_file(&marker);

        // 普通 ask 的限时放行不能替代签名放行。
        w.cli_ok("home", &["approval", "revoke-grant"]).await;
        let cred_ask = issue(&w, "asker", &[("--ask", "vault.read@home/vault/openai")]).await;
        w.cli_ok("home", &["approval", "timeout", "3s"]).await;
        let args = ["--agent", cred_ask.as_str(), "vault", "get", "openai"];
        let agent = w.cli("home", &args);
        let approver = async {
            let a = wait_for_approval(&w, "phone").await;
            assert_eq!(a["signature_required"], true, "条目要求签名，ask 授权也一样：{a}");
            let out = w.cli("laptop", &["approval", "approve", a["id"].as_str().unwrap(), "--ttl", "10m"]).await;
            assert_eq!(out.code, 105, "{}", out.stderr);
        };
        let (out, ()) = tokio::join!(agent, approver);
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert!(out.stdout.is_empty());

        // 关掉签名释放后，允许授权直接读取；本机主人（不是 agent）读取不需要审批。
        let v = w.cli_ok("laptop", &["vault", "policy", "openai", "--signed", "off"]).await;
        assert_eq!(v["version"], 2, "{v}");
        let v = w.cli_ok("home", &["vault", "ls"]).await;
        assert_eq!(v["entries"][0]["signed_release"], false, "{v}");
        let out = w.cli("home", &get).await;
        assert_eq!((out.code, out.stdout.as_str()), (0, "sk-signed-999\n"), "{}", out.stderr);
        let out = w.cli("home", &["vault", "get", "openai"]).await;
        assert_eq!(out.code, 0, "{}", out.stderr);
        // 策略的修改记审计；agent 不能改策略。
        let out = w.cli("laptop", &["--agent", cred.as_str(), "vault", "policy", "openai", "--signed", "on"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let out = w.cli("laptop", &["vault", "policy", "openai", "--signed", "off", "--max-ttl", "5m"]).await;
        assert_eq!(out.code, 107, "未标签名释放时不能有上限：{}", out.stderr);
    },
}

scenario! {
    name: member_sync_keeps_the_signed_release_policy,
    covers: "R138",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        w.cli_ok("laptop", &["vault", "put", "db", "--value", "pg-1", "--device", "home", "--signed"]).await;
        // 成员设备主动同步（VaultPullV2）后策略仍在；单次放行上限为 0。
        let v = w.cli_ok("home", &["vault", "sync"]).await;
        let _ = v;
        let v = w.cli_ok("home", &["vault", "ls"]).await;
        assert_eq!((v["entries"][0]["signed_release"].as_bool(), v["entries"][0]["max_ttl_ms"].as_u64()), (Some(true), Some(0)), "{v}");
        // 轮换秘密（vault put 不带 --signed）沿用原来的策略。
        w.cli_ok("laptop", &["vault", "put", "db", "--value", "pg-2", "--device", "home"]).await;
        let v = w.cli_ok("home", &["vault", "ls"]).await;
        assert_eq!(v["entries"][0]["signed_release"], true, "{v}");
        let _ = json("{}");
    },
}

scenario! {
    name: management_page_shows_signers_signed_tickets_and_sets_vault_policy,
    covers: "R137, R138",
    nodes: ["laptop", "home", "phone"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        use nexus_cli::management::{query, Request};
        use nexus_cli::UnixCtl;
        setup(&w).await;
        let key = key_file("c", 21);
        let key_arg = key.to_str().unwrap().to_string();
        w.cli_ok("home", &["approval", "signer", "allow-software", "on"]).await;
        w.cli_ok("phone", &["approval", "signer", "enroll", "--soft-key", &key_arg]).await;
        let op = |v: Value| -> Request { serde_json::from_value(v).expect("management operation") };
        let home = UnixCtl::new(&w.data_dir("home"), None);
        let laptop = UnixCtl::new(&w.data_dir("laptop"), None);

        // 本机登记的签名审批设备。
        let v = query(&home, op(serde_json::json!({"operation": "signer_status"}))).await.expect("signer_status");
        assert_eq!((v["signers"][0]["device"].as_str(), v["signers"][0]["kind"].as_str()), (Some("phone"), Some("software")), "{v}");
        assert_eq!(v["allowSoftware"], true);
        // 页面不能登记密钥、不能提交签名：白名单里没有这些操作。
        for bad in [
            serde_json::json!({"operation": "signer_enroll", "spki": "00"}),
            serde_json::json!({"operation": "approval_decide_signed", "node": "home", "id": "x"}),
            serde_json::json!({"operation": "signer_allow_software", "on": true}),
        ] {
            assert!(serde_json::from_value::<Request>(bad.clone()).is_err(), "{bad}");
        }

        // Vault 条目的签名释放开关：要再输入条目名确认；版本对不上时拒绝。
        w.cli_ok("laptop", &["vault", "put", "token", "--value", "t-1", "--device", "home"]).await;
        let v = query(&laptop, op(serde_json::json!({"operation": "vault_overview"}))).await.expect("vault_overview");
        assert_eq!(v["entries"][0]["signedRelease"], false, "{v}");
        let set = |expected: &str, version: u64| serde_json::json!({
            "operation": "vault_policy_set", "name": "token", "signed": true, "max_ttl_ms": 300000, "version": version, "expected": expected,
        });
        assert_eq!(query(&laptop, op(set("tok", 1))).await.unwrap_err().code, "confirmation_required");
        assert_eq!(query(&laptop, op(set("token", 9))).await.unwrap_err().code, "invalid_state");
        let v = query(&laptop, op(set("token", 1))).await.expect("vault_policy_set");
        assert_eq!((v["version"].as_u64(), v["signedRelease"].as_bool(), v["maxTtlMs"].as_u64()), (Some(2), Some(true), Some(300_000)), "{v}");
        let v = query(&home, op(serde_json::json!({"operation": "vault_overview"}))).await.expect("vault_overview");
        assert_eq!((v["entries"][0]["signedRelease"].as_bool(), v["entries"][0]["maxTtlMs"].as_u64()), (Some(true), Some(300_000)), "{v}");
        // 成员设备不能改策略。
        let bad = serde_json::json!({"operation": "vault_policy_set", "name": "token", "signed": false, "max_ttl_ms": 0, "version": 2, "expected": "token"});
        assert!(query(&home, op(bad)).await.is_err());

        // 需本人签名的待审批单在页面上只读显示。
        let cred = issue(&w, "ci", &[("--grant", "vault.read@home/vault/token")]).await;
        let args = ["--agent", cred.as_str(), "vault", "get", "token"];
        let agent = w.cli("home", &args);
        let page = async {
            let mut row = Value::Null;
            for _ in 0..100 {
                let v = query(&laptop, op(serde_json::json!({"operation": "signed_approvals"}))).await.expect("signed_approvals");
                if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
                    row = first.clone();
                    break;
                }
                w.run_for(Duration::from_millis(200)).await;
            }
            assert_eq!((row["signatureRequired"].as_bool(), row["maxTtlMs"].as_u64()), (Some(true), Some(300_000)), "{row}");
            w.cli_ok("phone", &["approval", "approve", row["id"].as_str().unwrap(), "--node", "home", "--sign-key", &key_arg]).await;
        };
        let (out, ()) = tokio::join!(agent, page);
        assert_eq!((out.code, out.stdout.as_str()), (0, "t-1\n"), "{}", out.stderr);

        // 移除登记要再输入设备名确认。
        let bad = query(&home, op(serde_json::json!({"operation": "signer_remove", "device": "phone", "expected": "phon"}))).await;
        assert_eq!(bad.unwrap_err().code, "confirmation_required");
        let v = query(&home, op(serde_json::json!({"operation": "signer_remove", "device": "phone", "expected": "phone"}))).await.expect("signer_remove");
        assert_eq!(v["signers"], serde_json::json!([]), "{v}");
    },
}
