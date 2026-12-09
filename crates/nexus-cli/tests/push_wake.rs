//! 审批与询问的推送唤醒（R136，UnifiedPush）。功能点见 docs/feature-points/agent-phone.md 的「R136 实现」。
//!
//! laptop 是管理设备，home 是 agent 请求的目标设备，phone 是 home 的审批设备（扮演手机：命令行 `nexus push enable/wake`
//! 与 Android App 走同一条本机控制通道）。推送中继用假的：仿真里是传输层的内存推送中继，真实后端是本机回环上的 HTTP 服务，
//! 记下完整的原始请求（请求行、头与正文），用来核对推送里没有敏感信息。

use nexus_testkit::{scenario, World};
use serde_json::Value;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

/// 真实后端收到的原始请求。
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// 假的推送中继。
struct FakePush {
    url: String,
    /// 真实后端：收到的原始请求，与回应的状态（0 = 直接断开，相当于中继不可用）。
    real: Option<(Seen, Arc<AtomicU16>)>,
}

impl FakePush {
    async fn start(w: &World) -> Self {
        if !w.is_real() {
            return Self { url: "https://push.sim/up/tok7Qx".into(), real: None };
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/up/tok7Qx", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(201));
        let (l2, s2) = (log.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else { return };
                let (log, status) = (l2.clone(), s2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = conn.read(&mut chunk).await else { return };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let len = text[..end]
                                .lines()
                                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let code = status.load(Ordering::SeqCst);
                    if code == 0 {
                        return; // 中继不可用：不回应直接断开
                    }
                    if (200..300).contains(&code) {
                        log.lock().unwrap().push(buf);
                    }
                    let reply = format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = conn.write_all(reply.as_bytes()).await;
                    let _ = conn.shutdown().await;
                });
            }
        });
        Self { url, real: Some((log, status)) }
    }

    /// 成功收到的推送正文。
    fn bodies(&self) -> Vec<String> {
        match &self.real {
            None => nexus_testkit::sim_push_received(&self.url).into_iter().map(|b| String::from_utf8(b).unwrap()).collect(),
            Some((log, _)) => log
                .lock()
                .unwrap()
                .iter()
                .map(|raw| {
                    let text = String::from_utf8_lossy(raw).to_string();
                    text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default()
                })
                .collect(),
        }
    }

    /// 推送中继能看到的全部内容（真实后端含请求行与请求头）。
    fn everything(&self) -> String {
        match &self.real {
            None => self.bodies().join("\n"),
            Some((log, _)) => log.lock().unwrap().iter().map(|r| String::from_utf8_lossy(r).to_string()).collect::<Vec<_>>().join("\n"),
        }
    }

    fn set_offline(&self, offline: bool) {
        match &self.real {
            None => nexus_testkit::sim_push_set_offline(&self.url, offline),
            Some((_, s)) => s.store(if offline { 0 } else { 201 }, Ordering::SeqCst),
        }
    }

    fn set_gone(&self) {
        match &self.real {
            None => nexus_testkit::sim_push_set_status(&self.url, Some(410)),
            Some((_, s)) => s.store(410, Ordering::SeqCst),
        }
    }

    async fn wait_for(&self, w: &World, count: usize) -> Vec<String> {
        for _ in 0..150 {
            let b = self.bodies();
            if b.len() >= count {
                return b;
            }
            w.run_for(Duration::from_millis(100)).await;
        }
        panic!("推送中继一直没有收到第 {count} 条推送：{:?}", self.bodies());
    }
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

async fn wait_for_approval(w: &World, approver: &str) -> Value {
    for _ in 0..100 {
        let v = w.cli_ok(approver, &["approval", "ls"]).await;
        if let Some(first) = v["approvals"].as_array().and_then(|a| a.first()) {
            return first.clone();
        }
        w.run_for(Duration::from_millis(200)).await;
    }
    panic!("{approver} 上一直没有出现审批单");
}

fn target<'a>(status: &'a Value, device: &str) -> Option<&'a Value> {
    status["targets"].as_array().unwrap().iter().find(|t| t["device"] == device)
}

async fn doctor_check(w: &World, node: &str, name: &str) -> Value {
    let out = w.cli(node, &["doctor", "--json"]).await;
    let v: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|e| panic!("doctor 输出不是 JSON（{e}）：{}", out.stdout));
    v["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).cloned().unwrap_or(Value::Null)
}

/// 等到 home 上 phone 的推送登记满足条件。
async fn wait_target(w: &World, pred: impl Fn(Option<&Value>) -> bool, what: &str) -> Value {
    for _ in 0..100 {
        let v = w.cli_ok("home", &["push", "status"]).await;
        if pred(target(&v, "phone")) {
            return v;
        }
        w.run_for(Duration::from_millis(100)).await;
    }
    panic!("home 上一直没有{what}");
}

scenario! {
    name: push_wakes_the_approver_with_an_opaque_handle_only,
    covers: "R136",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        let push = FakePush::start(&w).await;
        w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;
        w.cli_ok("home", &["approval", "timeout", "30s"]).await;
        let cred = issue(&w, "deploybot", &[], &["term.exec@home"]).await;

        // agent 不能动推送设置。
        let out = w.cli("laptop", &["--agent", &cred, "push", "status", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);

        // 手机打开推送：只有 home 接受登记（phone 是 home 的审批设备，不是 laptop 的）。
        let v = w.cli_ok("phone", &["push", "enable", &push.url]).await;
        assert_eq!(v["enabled"], true, "{v}");
        let nodes = v["nodes"].as_array().unwrap();
        let home = nodes.iter().find(|n| n["node"] == "home").unwrap();
        assert_eq!(home["registered"], true, "{v}");
        let laptop = nodes.iter().find(|n| n["node"] == "laptop").unwrap();
        assert_eq!(laptop["registered"], false, "{v}");
        assert!(laptop["error"].as_str().unwrap().contains("不是 laptop 的审批设备"), "{v}");
        // 不接受明文 http（回环以外）与带账号的地址。
        assert_eq!(w.cli("phone", &["push", "enable", "http://push.example.org/up"]).await.code, 107);
        assert_eq!(w.cli("phone", &["push", "enable", "https://u:p@push.example.org/up"]).await.code, 107);

        let st = w.cli_ok("home", &["push", "status"]).await;
        let t = target(&st, "phone").expect("home 上应有 phone 的推送登记");
        assert!(t["last"].is_null(), "{st}");
        // 管理设备 laptop 总是审批设备，不算“缺了推送”；phone 已登记。
        assert_eq!(st["approvers_without_push"], serde_json::json!([]), "{st}");
        assert_eq!(st["official_relay_deployed"], false, "{st}");
        let c = doctor_check(&w, "home", "push:phone").await;
        assert_eq!(c["status"], "ok", "{c}");
        assert!(c["detail"].as_str().unwrap().contains("未测"), "{c}");

        // 命中 ask：home 向推送地址发一个句柄；手机认出句柄、经 Nexus 通道取回单子并放行。
        let args = ["--agent", cred.as_str(), "exec", "home", "--reason", "迁移生产库", "--", "echo", "zq-secret-cmd"];
        let agent = w.cli("laptop", &args);
        let approver = async {
            let bodies = push.wait_for(&w, 1).await;
            let handle = bodies[0].clone();
            assert_eq!(handle.len(), 64, "推送内容应当只是 64 位十六进制句柄：{handle:?}");
            assert!(handle.bytes().all(|b| b.is_ascii_hexdigit()), "{handle:?}");
            let woke = w.cli_ok("phone", &["push", "wake", &handle]).await;
            assert_eq!((woke["known"].as_bool(), woke["node"].as_str()), (Some(true), Some("home")), "{woke}");
            let a = wait_for_approval(&w, "phone").await;
            assert_eq!(a["detail"], "echo zq-secret-cmd", "内容经 Nexus 通道取回：{a}");
            let id = a["id"].as_str().unwrap().to_string();
            w.cli_ok("phone", &["approval", "approve", &id]).await;
            handle
        };
        let (out, handle) = tokio::join!(agent, approver);
        assert_eq!((out.code, out.stdout.as_str()), (0, "zq-secret-cmd\n"), "{}", out.stderr);

        // 推送中继看到的一切里没有 agent、命令、资源、理由、网络 ID 或设备名。
        let seen = push.everything();
        let network = w.cli_ok("laptop", &["status"]).await;
        let mut secrets = vec!["deploybot".to_string(), "zq-secret-cmd".into(), "迁移生产库".into(), "term.exec".into(), "home".into(), "phone".into(), "laptop".into()];
        for key in ["root", "network_id", "node_id"] {
            if let Some(s) = network[key].as_str().filter(|s| s.len() >= 8) {
                secrets.push(s.to_string());
            }
        }
        for s in &secrets {
            assert!(!seen.contains(s.as_str()), "推送里出现了 {s:?}：{seen}");
        }
        if w.is_real() {
            assert!(!seen.to_ascii_lowercase().contains("user-agent"), "推送不带 User-Agent：{seen}");
            assert!(seen.to_ascii_lowercase().contains("urgency: high"), "{seen}");
        }
        // 伪造的句柄不认。
        let fake = w.cli_ok("phone", &["push", "wake", &"0".repeat(64)]).await;
        assert_eq!(fake["known"], false, "{fake}");

        // 目标设备审计记下“已发推送”；最近一次成功。
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "approval.push" && e["outcome"] == "allow"),
            "{audit}"
        );
        let st = wait_target(&w, |t| t.is_some_and(|t| t["last"]["ok"] == true), "最近一次推送成功").await;
        assert!(target(&st, "phone").unwrap()["last"]["detail"].as_str().unwrap().contains("已接收"), "{st}");

        // R139 的问题同样唤醒手机（--to phone 只唤醒它）。
        let asker = issue(&w, "asker", &["human.ask@home"], &[]).await;
        let args = ["--agent", asker.as_str(), "ask-human", "还继续吗？", "--to", "phone", "--timeout", "2s", "--json"];
        let q = w.cli("home", &args);
        let (out, bodies) = tokio::join!(q, push.wait_for(&w, 2));
        assert_eq!(bodies[1], handle, "同一台设备沿用同一个句柄");
        // 没人回答：仍是 timeout（退出码 124），推送不改变结局。
        assert_eq!(out.code, 124, "{}", out.stderr);
        assert!(out.stdout.contains("timeout"), "没人回答仍是 timeout：{}", out.stdout);
    },
}

scenario! {
    name: lost_push_changes_nothing_and_old_handles_stop_working,
    covers: "R136",
    nodes: ["laptop", "home", "phone"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home", "phone"]).await;
        let push = FakePush::start(&w).await;
        w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;
        w.cli_ok("home", &["approval", "timeout", "2s"]).await;
        let cred = issue(&w, "ci", &[], &["term.exec@home"]).await;
        w.cli_ok("phone", &["push", "enable", &push.url]).await;

        // 推送中继不可用：结果与没有推送时一致，超时按拒绝（105）；doctor 说明推送不可用。
        push.set_offline(true);
        let out = w.cli("laptop", &["--agent", &cred, "exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        assert_eq!(error_line(&out.stderr)["error"], "approval_timeout", "{}", out.stderr);
        wait_target(&w, |t| t.is_some_and(|t| t["last"]["ok"] == false), "记下推送失败").await;
        let c = doctor_check(&w, "home", "push:phone").await;
        assert_eq!(c["status"], "warn", "{c}");
        assert!(c["detail"].as_str().unwrap().contains("推送不可用"), "{c}");
        assert!(c["detail"].as_str().unwrap().contains("超时拒绝"), "{c}");
        assert!(c["suggestion"].as_str().unwrap().contains("官方推送中继未部署"), "{c}");
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            !audit["events"].as_array().unwrap().iter().any(|e| e["principal"]["label"] == "ci" && e["outcome"] == "approved"),
            "推送失败不会变成放行：{audit}"
        );
        push.set_offline(false);

        // 推送恢复：拿到当前句柄。
        let before = push.bodies().len();
        let out = w.cli("laptop", &["--agent", &cred, "exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        let handle = push.wait_for(&w, before + 1).await.last().unwrap().clone();

        // 撤销审批资格：登记立即删除，之后不再推送。
        w.cli_ok("home", &["device", "set-approver", "phone", "off"]).await;
        wait_target(&w, |t| t.is_none(), "删除 phone 的登记").await;
        let count = push.bodies().len();
        let out = w.cli("laptop", &["--agent", &cred, "exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        w.run_for(Duration::from_millis(500)).await;
        assert_eq!(push.bodies().len(), count, "撤销审批资格后不再推送");
        // 不是审批设备就登记不上。
        let v = w.cli_ok("phone", &["push", "enable", &push.url]).await;
        let home = v["nodes"].as_array().unwrap().iter().find(|n| n["node"] == "home").cloned().unwrap();
        assert_eq!(home["registered"], false, "{v}");

        // 恢复资格、重新登记后，手机关闭推送：home 删除登记，手机不再认旧句柄。
        w.cli_ok("home", &["device", "set-approver", "phone", "on"]).await;
        w.cli_ok("phone", &["push", "enable", &push.url]).await;
        wait_target(&w, |t| t.is_some(), "重新登记").await;
        let v = w.cli_ok("phone", &["push", "disable"]).await;
        assert_eq!(v["enabled"], false, "{v}");
        wait_target(&w, |t| t.is_none(), "删除关闭推送的 phone 的登记").await;
        let woke = w.cli_ok("phone", &["push", "wake", &handle]).await;
        assert_eq!(woke["known"], false, "关闭推送后旧句柄失效：{woke}");
        let count = push.bodies().len();
        let out = w.cli("laptop", &["--agent", &cred, "exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        w.run_for(Duration::from_millis(500)).await;
        assert_eq!(push.bodies().len(), count, "关闭推送后不再推送");

        // 推送中继说推送地址已失效（410）：home 删除登记。
        w.cli_ok("phone", &["push", "enable", &push.url]).await;
        wait_target(&w, |t| t.is_some(), "再次登记").await;
        push.set_gone();
        let out = w.cli("laptop", &["--agent", &cred, "exec", "home", "--", "echo", "ok"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
        wait_target(&w, |t| t.is_none(), "因推送地址失效删除登记").await;
        // 推送失效后，审批设备回到“没有登记推送”的提示。
        let c = doctor_check(&w, "home", "push").await;
        assert_eq!(c["status"], "info", "{c}");
        assert!(c["detail"].as_str().unwrap().contains("phone"), "{c}");
    },
}
