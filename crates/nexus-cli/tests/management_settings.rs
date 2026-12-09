//! R157（管理界面补齐：规则编辑、Vault、网络参数）与 R158（无头 `nexus ui` 的安全红线）。
//! 功能点见 docs/feature-points/management-ui-completion.md。

use nexus_cli::management::{query, Request};
use nexus_cli::{call, UnixCtl};
use nexus_net_core::route::{Matcher, Outbound, Rule};
use nexus_testkit::{scenario, World};
use nexus_wire::{CtlRequest, CtlResponse, ErrorCode};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn request(value: Value) -> Request {
    serde_json::from_value(value).expect("management operation")
}

async fn issue(w: &World, label: &str, grants: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for g in grants {
        args.extend(["--grant", g]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("凭据").to_string()
}

scenario! {
    name: management_edits_rules_by_preview_and_cas_with_lkg_rollback,
    covers: "R157",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "a.example.org", "--reject"]).await;
        w.cli_ok("laptop", &["route", "add", "--cidr", "10.20.0.0/16", "--direct"]).await;
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "b.example.org", "--direct"]).await;

        let edit = |index: u32, rule: Value| request(json!({"operation":"rule_replace_preview","index":index,"rule":rule}));
        let exit_home = json!({"match_kind":"cidr","value":"10.20.0.0/16","action":{"kind":"exit","destination":"home"}});
        // 不存在的序号、与原规则相同、出口设备不存在都在预览时拒绝。
        assert_eq!(query(&ctl, edit(9, exit_home.clone())).await.unwrap_err().code, "not_found");
        let same = json!({"match_kind":"cidr","value":"10.20.0.0/16","action":{"kind":"direct"}});
        assert_eq!(query(&ctl, edit(2, same)).await.unwrap_err().code, "invalid_input");
        let ghost = json!({"match_kind":"cidr","value":"10.20.0.0/16","action":{"kind":"exit","destination":"ghost"}});
        assert_eq!(query(&ctl, edit(2, ghost)).await.unwrap_err().code, "exit_not_found");

        // 预览只读，给出修改前后。
        let preview = query(&ctl, edit(2, exit_home.clone())).await.unwrap();
        assert_eq!(preview["before"], json!({"match":"10.20.0.0/16","outbound":"直连"}));
        assert_eq!(preview["outbound"], "经 home 出去");
        assert_eq!(preview["canApply"], true);
        assert_eq!(query(&ctl, Request::Routes {}).await.unwrap()["rules"][1]["outbound"], "直连");

        // 别处改了规则：旧预览与原始 CAS 都被拒绝，不替换。
        w.cli_ok("laptop", &["route", "add", "--domain-exact", "c.example.org", "--direct"]).await;
        let stale = request(json!({"operation":"rule_replace","index":2,"rule":exit_home,"preview":preview["preview"]}));
        assert_eq!(query(&ctl, stale).await.unwrap_err().code, "preview_stale");
        let raw = CtlRequest::RouteReplaceIfUnchanged {
            index: 2,
            rule: Rule { matcher: Matcher::parse_cidr("10.20.0.0/16").unwrap(), outbound: Outbound::Reject },
            expected: Vec::new(),
        };
        assert!(matches!(call(&ctl, raw.clone()).await.unwrap(), CtlResponse::Error(e) if e.code == ErrorCode::InvalidState));

        // agent 凭据不能编辑规则，也不能改 Vault 授权。
        let bot = issue(&w, "bot", &["node.info@**"]).await;
        let agent_ctl = UnixCtl::at_socket(w.agent_socket("laptop"), Some(nexus_wire::AgentCredential::decode(&bot).unwrap()));
        assert!(matches!(call(&agent_ctl, raw).await.unwrap(), CtlResponse::Error(e) if e.code == ErrorCode::Denied));
        let vault_raw = CtlRequest::VaultGrantSet { name: "x".into(), devices: vec![], version: 1 };
        assert!(matches!(call(&agent_ctl, vault_raw).await.unwrap(), CtlResponse::Error(e) if e.code == ErrorCode::Denied));

        // 重新预览后替换；顺序不变，替换前保存 LKG，回滚恢复原规则。
        let preview = query(&ctl, edit(2, exit_home.clone())).await.unwrap();
        let replaced = query(&ctl, request(json!({
            "operation":"rule_replace","index":2,"rule":exit_home,"preview":preview["preview"]
        }))).await.unwrap();
        assert_eq!(replaced["total"], 4);
        let rules = query(&ctl, Request::Routes {}).await.unwrap()["rules"].clone();
        assert_eq!(rules[1]["match"], "10.20.0.0/16");
        assert_eq!(rules[1]["outbound"], "经 home 出去");
        assert_eq!(rules[2]["match"], "exact:b.example.org");
        query(&ctl, Request::RuleRollback {}).await.unwrap();
        assert_eq!(query(&ctl, Request::Routes {}).await.unwrap()["rules"][1]["outbound"], "直连");

        // 改宽后遮蔽了后面的规则：列为新出现的冲突，作为提醒；被编辑的那条自身被遮蔽时不可应用。
        let widen = json!({"match_kind":"domain","value":"example.org","action":{"kind":"direct"}});
        let widened = query(&ctl, edit(1, widen)).await.unwrap();
        assert_eq!(widened["canApply"], true);
        assert!(widened["introducedIssues"].as_array().unwrap().iter().any(|i| i["rule_index"] == 3), "{widened}");
        // 被编辑的那条自身被前面的规则遮蔽（10.20.0.0/16 在第 2 条）时不可应用，也不能强行提交。
        w.cli_ok("laptop", &["route", "add", "--cidr", "192.0.2.0/24", "--direct"]).await;
        let under = json!({"match_kind":"cidr","value":"10.20.1.0/24","action":{"kind":"reject"}});
        let blocked = query(&ctl, edit(5, under.clone())).await.unwrap();
        assert_eq!(blocked["canApply"], false, "{blocked}");
        assert_eq!(blocked["issues"][0]["shadowed_by"], 2, "{blocked}");
        let refused = request(json!({"operation":"rule_replace","index":5,"rule":under,"preview":blocked["preview"]}));
        assert_eq!(query(&ctl, refused).await.unwrap_err().code, "preview_stale");
        assert_eq!(query(&ctl, Request::Routes {}).await.unwrap()["rules"][4]["match"], "192.0.2.0/24");
    },
}

scenario! {
    name: management_vault_page_shows_metadata_only_and_changes_grants_with_confirmation,
    covers: "R157, R74",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        w.cli_ok("laptop", &["vault", "put", "api_token", "--value", "sk-very-secret-777", "--device", "home"]).await;
        w.cli_ok("laptop", &["vault", "put", "db_pass", "--value", "pg-very-secret-888"]).await;
        issue(&w, "reader", &["vault.read@laptop/vault/api_token"]).await;
        w.cli_ok("laptop", &["vault", "get", "db_pass"]).await;

        let overview = query(&ctl, Request::VaultOverview {}).await.unwrap();
        let text = overview.to_string();
        assert!(!text.contains("very-secret"), "界面数据不能含秘密：{text}");
        assert_eq!(overview["isAdmin"], true);
        let api = overview["entries"].as_array().unwrap().iter().find(|e| e["name"] == "api_token").unwrap().clone();
        assert_eq!(api["devices"], json!(["home", "laptop"]));
        assert!(overview["agents"].as_array().unwrap().iter().any(|a| a["label"] == "reader"
            && a["grants"][0] == json!({"device":"laptop","entry":"api_token"})), "{overview}");
        assert_eq!(overview["rotateNeeded"], json!([]));

        let audit = query(&ctl, Request::VaultAudit {}).await.unwrap();
        assert!(!audit.to_string().contains("very-secret"));
        assert!(audit["records"].as_array().unwrap().iter().any(|r| r["entry"] == "db_pass" && r["outcome"] == "allow"), "{audit}");

        // 二次确认：条目名对不上不改；版本对不上（别处改过）不改；授权集没变不改；名册里没有的设备不改。
        let set = |devices: Value, version: Value, expected: &str| request(json!({
            "operation":"vault_grant_set","name":"api_token","devices":devices,"version":version,"expected":expected
        }));
        assert_eq!(query(&ctl, set(json!([]), api["version"].clone(), "api")).await.unwrap_err().code, "confirmation_required");
        assert_eq!(query(&ctl, set(json!([]), json!(99), "api_token")).await.unwrap_err().code, "invalid_state");
        assert_eq!(query(&ctl, set(json!(["home"]), api["version"].clone(), "api_token")).await.unwrap_err().code, "invalid_input");
        let grant_db = |devices: Value, version: u64, expected: &str| request(json!({
            "operation":"vault_grant_set","name":"db_pass","devices":devices,"version":version,"expected":expected
        }));
        assert!(query(&ctl, grant_db(json!(["ghost"]), 1, "db_pass")).await.is_err());
        assert_eq!(w.cli("home", &["vault", "get", "db_pass"]).await.code, 109);

        // 成员设备只读：不能新增授权；agent 凭据经本机控制入口也被拒。
        let member = UnixCtl::new(&w.data_dir("home"), None);
        assert!(query(&member, grant_db(json!(["home"]), 1, "db_pass")).await.is_err());
        let bot = issue(&w, "bot", &["vault.read@laptop/vault/db_pass"]).await;
        let agent_ctl = UnixCtl::at_socket(w.agent_socket("laptop"), Some(nexus_wire::AgentCredential::decode(&bot).unwrap()));
        let raw = CtlRequest::VaultGrantSet { name: "db_pass".into(), devices: vec!["home".into()], version: 1 };
        assert!(matches!(call(&agent_ctl, raw).await.unwrap(), CtlResponse::Error(e) if e.code == ErrorCode::Denied));
        assert_eq!(w.cli("home", &["vault", "get", "db_pass"]).await.code, 109);

        // 新增授权：管理设备本机解开后按新授权集重新加密推送，home 随即能读到，不需要重新输入秘密。
        let granted = query(&ctl, grant_db(json!(["home"]), 1, "db_pass")).await.unwrap();
        assert_eq!(granted["devices"], json!(["home", "laptop"]));
        assert_eq!(granted["version"], 2);
        assert!(!granted.to_string().contains("very-secret"));
        assert_eq!(w.cli_ok("home", &["vault", "get", "db_pass"]).await["value"], "pg-very-secret-888");
        // 用旧版本号再提交一次：版本冲突被拒。
        assert_eq!(query(&ctl, grant_db(json!([]), 1, "db_pass")).await.unwrap_err().code, "invalid_state");
        // 审计里有这次新增授权。
        let audit = query(&ctl, Request::VaultAudit {}).await.unwrap();
        assert!(audit["records"].as_array().unwrap().iter().any(|r| r["action"] == "grant"
            && r["entry"] == "db_pass" && r["device"] == "home" && r["outcome"] == "allow"), "{audit}");

        // 撤销 home：home 擦除本地密文，管理设备不需要重新输入秘密，值不变。
        assert_eq!(w.cli_ok("home", &["vault", "get", "api_token"]).await["value"], "sk-very-secret-777");
        let narrowed = query(&ctl, set(json!([]), api["version"].clone(), "api_token")).await.unwrap();
        assert_eq!(narrowed["devices"], json!(["laptop"]));
        assert!(!narrowed.to_string().contains("very-secret"));
        assert_eq!(w.cli("home", &["vault", "get", "api_token"]).await.code, 109);
        assert_eq!(w.cli_ok("laptop", &["vault", "get", "api_token"]).await["value"], "sk-very-secret-777");
        // home 见过当前版本：吊销它时照样列入待轮换。
        w.cli("laptop", &["device", "revoke", "home"]).await;
        let after = query(&ctl, Request::VaultOverview {}).await.unwrap();
        assert!(after["rotateNeeded"].as_array().unwrap().iter()
            .any(|r| r["device"] == "home" && r["entries"].as_array().unwrap().contains(&json!("api_token"))), "{after}");

        // 删除条目同样要再输入名字。
        let remove = |expected: &str| request(json!({"operation":"vault_remove","name":"db_pass","expected":expected}));
        assert_eq!(query(&ctl, remove("db")).await.unwrap_err().code, "confirmation_required");
        query(&ctl, remove("db_pass")).await.unwrap();
        assert!(!query(&ctl, Request::VaultOverview {}).await.unwrap()["entries"].to_string().contains("db_pass"));
    },
}

scenario! {
    name: management_network_settings_reads_launch_params_and_confirms_hot_changes,
    covers: "R157, R154",
    nodes: ["laptop", "home"],
    sim: (pending "the native adapter opens an operating-system control endpoint"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let ctl = UnixCtl::new(&w.data_dir("laptop"), None);
        let member = UnixCtl::new(&w.data_dir("home"), None);
        let settings = query(&ctl, Request::NetworkSettings {}).await.unwrap();
        assert_eq!(settings["isAdmin"], true);
        assert_eq!(settings["exit"]["enabled"], false);
        assert!(settings["anchor"]["url"].is_null());
        let params = settings["runtime"]["launch"]["params"].as_array().expect("真实常驻程序有启动参数");
        assert!(params.iter().any(|p| p["key"] == "relay"), "{settings}");
        assert_eq!(query(&member, Request::NetworkSettings {}).await.unwrap()["isAdmin"], false);

        let exit = |enabled: bool, confirmed: bool| request(json!({"operation":"network_exit_set","enabled":enabled,"confirmed":confirmed}));
        assert_eq!(query(&ctl, exit(true, false)).await.unwrap_err().code, "confirmation_required");
        assert_eq!(query(&ctl, exit(true, true)).await.unwrap()["enabled"], true);
        assert_eq!(query(&ctl, Request::NetworkSettings {}).await.unwrap()["exit"]["enabled"], true);

        let anchor = |url: Value, confirmed: bool| request(json!({"operation":"network_anchor_set","url":url,"confirmed":confirmed}));
        assert_eq!(query(&ctl, anchor(json!("https://anchor.example.net"), false)).await.unwrap_err().code, "confirmation_required");
        assert_eq!(query(&ctl, anchor(json!("http://anchor.example.net"), true)).await.unwrap_err().code, "invalid_input");
        let set = query(&ctl, anchor(json!("https://anchor.example.net"), true)).await.unwrap();
        assert_eq!(set["url"], "https://anchor.example.net");
        // 成员设备不是管理设备：改锚点被常驻程序拒绝。
        assert!(query(&member, anchor(json!(null), true)).await.is_err());
        let cleared = query(&ctl, anchor(json!(null), true)).await.unwrap();
        assert!(cleared["url"].is_null());
    },
}

/// 启动真实的 `nexus ui`，读出终端打印的登录链接。
struct UiProcess {
    child: Child,
    port: u16,
    token: String,
}

impl Drop for UiProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_ui(bin: &std::path::Path, data_dir: &std::path::Path, assets: &std::path::Path) -> UiProcess {
    let mut child = Command::new(bin)
        .args(["--data-dir"]).arg(data_dir)
        .args(["ui", "--listen", "127.0.0.1:0", "--dir"]).arg(assets)
        .env_remove("NEXUS_AGENT")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 nexus ui");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let link = loop {
        let line = lines.next().expect("nexus ui 没有打印登录链接").unwrap();
        if let Some(pos) = line.find("http://127.0.0.1:") {
            break line[pos..].trim().to_string();
        }
    };
    let rest = link.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, query) = rest.split_once("/login?token=").expect("链接格式");
    UiProcess { child, port: port.parse().unwrap(), token: query.to_string() }
}

/// 发一个原始 HTTP/1.1 请求，返回状态码、请求头（小写名）与正文。
fn http(port: u16, raw: String) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    (status, headers, body.to_string())
}

fn get(port: u16, path: &str, host: &str, cookie: Option<&str>) -> (u16, Vec<(String, String)>, String) {
    let cookie = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    http(port, format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{cookie}Connection: close\r\n\r\n"))
}

fn post(port: u16, host: &str, origin: Option<&str>, cookie: Option<&str>, body: &str) -> (u16, Vec<(String, String)>, String) {
    let origin = origin.map(|o| format!("Origin: {o}\r\n")).unwrap_or_default();
    let cookie = cookie.map(|c| format!("Cookie: {c}\r\n")).unwrap_or_default();
    http(port, format!(
        "POST /api/query HTTP/1.1\r\nHost: {host}\r\n{origin}{cookie}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

scenario! {
    name: nexus_ui_requires_one_time_token_same_origin_and_owner_identity,
    covers: "R158, R16",
    nodes: ["laptop", "home"],
    sim: (pending "nexus ui is a separate process with a loopback HTTP listener"),
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let assets = tempfile::tempdir().unwrap();
        std::fs::write(assets.path().join("index.html"), "<!doctype html><html><head><title>t</title></head><body></body></html>").unwrap();
        std::fs::write(assets.path().join("secret.txt"), "outside-assets").unwrap();
        let bin = w.nexus_bin();
        let data_dir = w.data_dir("laptop");

        // agent 凭据不能打开管理界面（R16 权限隔离），也不会去监听端口。
        let bot = issue(&w, "bot", &["node.info@**"]).await;
        let refused = w.cli("laptop", &["--agent", &bot, "ui", "--dir", assets.path().to_str().unwrap()]).await;
        assert_eq!(refused.code, 105, "{refused:?}");
        // 非回环监听地址直接拒绝。
        let public = w.cli("laptop", &["ui", "--listen", "0.0.0.0:0", "--dir", assets.path().to_str().unwrap()]).await;
        assert_eq!(public.code, 107, "{public:?}");

        let ui = spawn_ui(&bin, &data_dir, assets.path());
        let port = ui.port;
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        tokio::task::spawn_blocking(move || {
            let token = ui.token.clone();
            assert_eq!(token.len(), 64);
            // 没登录：页面和接口都拒绝。
            assert_eq!(get(port, "/", &host, None).0, 401);
            assert_eq!(post(port, &host, Some(&origin), None, r#"{"operation":"devices"}"#).0, 401);
            // 错误令牌。
            assert_eq!(get(port, &format!("/login?token={}", "0".repeat(64)), &host, None).0, 403);
            assert_eq!(get(port, "/login?token=", &host, None).0, 403);
            // 错误 Host（DNS 重绑定）：即使令牌正确也不接受，也不消耗令牌。
            assert_eq!(get(port, &format!("/login?token={token}"), &format!("rebind.example:{port}"), None).0, 421);
            assert_eq!(get(port, &format!("/login?token={token}"), "127.0.0.1:1", None).0, 421);
            // 正确令牌：换成 HttpOnly、SameSite=Strict 的会话 Cookie。
            let (status, headers, _) = get(port, &format!("/login?token={token}"), &host, None);
            assert_eq!(status, 303);
            let set_cookie = header(&headers, "set-cookie").unwrap().to_string();
            assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"), "{set_cookie}");
            assert!(!set_cookie.contains(&token));
            let cookie = set_cookie.split(';').next().unwrap().to_string();
            // 登录链接只能用一次。
            assert_eq!(get(port, &format!("/login?token={token}"), &host, None).0, 403);

            // 页面：注入同源传输标记，带严格 CSP 与防嵌入。
            let (status, headers, body) = get(port, "/", &host, Some(&cookie));
            assert_eq!(status, 200);
            assert!(body.contains(r#"<meta name="nexus-transport" content="http">"#));
            let csp = header(&headers, "content-security-policy").unwrap();
            assert!(csp.contains("frame-ancestors 'none'") && csp.contains("connect-src 'self'"), "{csp}");
            assert_eq!(header(&headers, "x-frame-options"), Some("DENY"));
            assert_eq!(get(port, "/../secret.txt", &host, Some(&cookie)).0, 404);
            assert_eq!(get(port, "/", &format!("evil.example:{port}"), Some(&cookie)).0, 421);

            // 接口：错误 Origin、缺 Origin、错误 Host 一律拒绝。
            let devices = r#"{"operation":"devices"}"#;
            assert_eq!(post(port, &host, Some(&format!("http://evil.example:{port}")), Some(&cookie), devices).0, 403);
            assert_eq!(post(port, &host, Some("null"), Some(&cookie), devices).0, 403);
            assert_eq!(post(port, &host, None, Some(&cookie), devices).0, 403);
            assert_eq!(post(port, &format!("evil.example:{port}"), Some(&origin), Some(&cookie), devices).0, 421);
            assert_eq!(post(port, &host, Some(&origin), Some(&format!("nexus_ui_session={}", "0".repeat(64))), devices).0, 401);
            // 白名单之外的操作不能用（没有原始 CtlRequest，也没有读 Vault 值的操作）。
            let (status, _, body) = post(port, &host, Some(&origin), Some(&cookie), r#"{"operation":"vault_get","name":"x"}"#);
            assert_eq!(status, 400, "{body}");
            // 本人身份：经本人控制入口拿到和 CLI 一样的设备列表。
            let (status, _, body) = post(port, &host, Some(&origin), Some(&cookie), devices);
            assert_eq!(status, 200);
            let reply: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(reply["ok"], true, "{reply}");
            assert!(reply["data"]["devices"].as_array().unwrap().iter().any(|d| d["name"] == "home"));
            drop(ui);
            // 进程结束后会话随之失效：端口上不再有服务。
            assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        })
        .await
        .unwrap();
    },
}
