//! 网页推送通知（R173）。功能点见 docs/feature-points/web-node-iteration.md 的 F173-2…4。
//!
//! laptop 是管理设备（登记通行密钥、签发 agent 凭据），home 是 agent 干活的设备。浏览器运行的是网页节点核心里页面用的
//! 同一份代码（`WebNode::web_push_register` / `web_push_unregister`）；页面向浏览器要订阅这一步由测试扮演：
//! 测试自己生成订阅的 P-256 密钥对、认证密钥和 VAPID 密钥对（浏览器里分别由 PushManager 和 WebCrypto 生成）。
//! 推送服务用假的：仿真里是传输层的内存推送中继，真实后端是本机回环上的 HTTP 服务，记下完整的原始请求。
//! 假推送服务用订阅私钥按 RFC 8291 解密、按 RFC 8292 验 VAPID 签名，核对解出来的只有句柄。

use aes_gcm_webpush::aead::{Aead, KeyInit};
use nexus_core_proto::approval::Decision;
use nexus_core_proto::webauthn::soft::SoftAuthenticator;
use nexus_testkit::{scenario, Browser, World};
use nexus_web_core::WebPushResult;
use p256_webpush::ecdsa::signature::Verifier;
use serde_json::Value;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---- 订阅（浏览器一侧的密钥） ----

fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn unb64url(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("不是 base64url：{s}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

struct Subscription {
    endpoint: String,
    ua: p256_webpush::SecretKey,
    auth: [u8; 16],
    vapid: p256_webpush::ecdsa::SigningKey,
}

impl Subscription {
    fn new(endpoint: &str, seed: u8) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            ua: p256_webpush::SecretKey::from_slice(&[seed; 32]).unwrap(),
            auth: [seed ^ 0x5a; 16],
            vapid: p256_webpush::ecdsa::SigningKey::from_slice(&[seed.wrapping_add(1); 32]).unwrap(),
        }
    }
    fn ua_public(&self) -> Vec<u8> {
        self.ua.public_key().to_sec1_bytes().into_vec()
    }
    fn vapid_public(&self) -> Vec<u8> {
        self.vapid.verifying_key().to_sec1_point(false).as_bytes().to_vec()
    }
    async fn register(&self, browser: &Browser, device: &str, handle: &str) -> WebPushResult {
        let p256dh = b64url(&self.ua_public());
        let vapid = b64url(&self.vapid.to_bytes());
        browser.web_push_register(device, &self.endpoint, &p256dh, &b64url(&self.auth), &vapid, handle).await
    }

    /// RFC 8291：用订阅私钥解开 aes128gcm 消息体。
    fn decrypt(&self, body: &[u8]) -> Vec<u8> {
        use hkdf_webpush::Hkdf;
        use sha2_webpush::Sha256;
        assert!(body.len() > 21, "消息体太短：{body:?}");
        let salt = &body[..16];
        let rs = u32::from_be_bytes(body[16..20].try_into().unwrap());
        assert!(rs >= 18, "rs {rs}");
        let idlen = body[20] as usize;
        let keyid = &body[21..21 + idlen];
        let sealed = &body[21 + idlen..];
        let as_public = p256_webpush::PublicKey::from_sec1_bytes(keyid).expect("keyid 应当是发送方的临时公钥");
        let shared = p256_webpush::ecdh::diffie_hellman(self.ua.to_nonzero_scalar(), as_public.as_affine());
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(&self.ua_public());
        info.extend_from_slice(keyid);
        let mut ikm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&self.auth), shared.raw_secret_bytes()).expand(&info, &mut ikm).unwrap();
        let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
        let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
        hk.expand(b"Content-Encoding: aes128gcm\0", &mut cek).unwrap();
        hk.expand(b"Content-Encoding: nonce\0", &mut nonce).unwrap();
        let cipher = aes_gcm_webpush::Aes128Gcm::new_from_slice(&cek).unwrap();
        let mut plain = cipher.decrypt(&aes_gcm_webpush::Nonce::from(nonce), sealed).expect("用订阅私钥应当能解密");
        // 去掉填充，最后一条记录的分隔符是 0x02。
        while plain.last() == Some(&0) {
            plain.pop();
        }
        assert_eq!(plain.pop(), Some(2), "最后一条记录以 0x02 结尾");
        plain
    }

    /// RFC 8292：`Authorization: vapid t=<JWT>, k=<公钥>`，公钥是这个订阅的 VAPID 公钥，签名对，`aud` 是推送地址的源。
    fn verify_vapid(&self, authorization: &str, real: bool) {
        let rest = authorization.strip_prefix("vapid t=").unwrap_or_else(|| panic!("不是 vapid 授权：{authorization}"));
        let (jwt, k) = rest.split_once(", k=").expect("应当有 k=");
        assert_eq!(unb64url(k), self.vapid_public(), "k 是订阅时的 applicationServerKey");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "{jwt}");
        let header: Value = serde_json::from_slice(&unb64url(parts[0])).unwrap();
        assert_eq!(header["alg"], "ES256", "{header}");
        let claims: Value = serde_json::from_slice(&unb64url(parts[1])).unwrap();
        let origin = self.endpoint.split('/').take(3).collect::<Vec<_>>().join("/");
        assert_eq!(claims["aud"], origin, "{claims}");
        assert!(claims["sub"].as_str().unwrap().starts_with("mailto:"), "{claims}");
        let exp = claims["exp"].as_u64().expect("exp");
        if real {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            assert!(exp > now && exp <= now + 24 * 3600, "exp {exp} 应在 24 小时内（now {now}）");
        }
        let sig = p256_webpush::ecdsa::Signature::from_slice(&unb64url(parts[2])).unwrap();
        self.vapid.verifying_key().verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).expect("VAPID 签名应当正确");
    }
}

// ---- 假推送服务 ----

/// 一条收到的推送：请求头（小写名）、正文与推送服务看到的全部文本（真实后端含请求行与头）。
struct Pushed {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw_head: String,
}

impl Pushed {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

type Log = Arc<Mutex<Vec<Pushed>>>;

struct FakePushService {
    url: String,
    real: Option<(Log, Arc<AtomicU16>)>,
}

impl FakePushService {
    async fn start(w: &World) -> Self {
        if !w.is_real() {
            return Self { url: "https://push.sim/wpush/fAkE-sub".into(), real: None };
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/wpush/fAkE-sub", listener.local_addr().unwrap());
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(201));
        let (l2, s2) = (log.clone(), status.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else { return };
                let (log, status) = (l2.clone(), s2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_end, len) = loop {
                        let Ok(n) = conn.read(&mut chunk).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(end) = buf.windows(4).position(|x| x == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_string();
                            let len = head
                                .lines()
                                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break (end, len);
                            }
                        }
                    };
                    let code = status.load(Ordering::SeqCst);
                    if code == 0 {
                        return; // 推送服务不可用：不回应直接断开
                    }
                    if (200..300).contains(&code) {
                        let raw_head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                        let headers = raw_head
                            .lines()
                            .skip(1)
                            .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())))
                            .collect();
                        let body = buf[head_end + 4..head_end + 4 + len].to_vec();
                        log.lock().unwrap().push(Pushed { headers, body, raw_head });
                    }
                    let reply = format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = conn.write_all(reply.as_bytes()).await;
                    let _ = conn.shutdown().await;
                });
            }
        });
        Self { url, real: Some((log, status)) }
    }

    fn count(&self) -> usize {
        match &self.real {
            None => nexus_testkit::sim_push_received(&self.url).len(),
            Some((log, _)) => log.lock().unwrap().len(),
        }
    }

    fn take(&self, i: usize) -> Pushed {
        match &self.real {
            None => {
                let body = nexus_testkit::sim_push_received(&self.url).remove(i);
                let headers = nexus_testkit::sim_push_received_headers(&self.url).remove(i);
                let raw_head = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\r\n");
                Pushed { headers, body, raw_head }
            }
            Some((log, _)) => {
                let l = log.lock().unwrap();
                let p = &l[i];
                Pushed { headers: p.headers.clone(), body: p.body.clone(), raw_head: p.raw_head.clone() }
            }
        }
    }

    fn set_status(&self, offline: bool, gone: bool) {
        match &self.real {
            None => {
                nexus_testkit::sim_push_set_offline(&self.url, offline);
                nexus_testkit::sim_push_set_status(&self.url, gone.then_some(410));
            }
            Some((_, s)) => s.store(if offline { 0 } else if gone { 410 } else { 201 }, Ordering::SeqCst),
        }
    }

    async fn wait_for(&self, w: &World, count: usize) {
        for _ in 0..150 {
            if self.count() >= count {
                return;
            }
            w.run_for(Duration::from_millis(100)).await;
        }
        panic!("推送服务一直没有收到第 {count} 条推送（现在 {} 条）", self.count());
    }
}

// ---- 场景工具 ----

fn passkey(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new([seed; 32], "bewith.link", "https://bewith.link")
}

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

async fn issue(w: &World, label: &str, asks: &[&str]) -> String {
    let mut args = vec!["agent", "issue", "--label", label, "--ttl", "4h"];
    for a in asks {
        args.extend(["--ask", a]);
    }
    w.cli_ok("laptop", &args).await["credential"].as_str().expect("应当输出凭据").to_string()
}

fn handle(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn web_target<'a>(status: &'a Value, label: &str) -> Option<&'a Value> {
    status["targets"].as_array().unwrap().iter().find(|t| t["device"] == format!("web:{label}"))
}

async fn wait_target(w: &World, label: &str, pred: impl Fn(Option<&Value>) -> bool, what: &str) -> Value {
    for _ in 0..100 {
        let v = w.cli_ok("home", &["push", "status"]).await;
        if pred(web_target(&v, label)) {
            return v;
        }
        w.run_for(Duration::from_millis(100)).await;
    }
    panic!("home 上一直没有{what}：{}", w.cli_ok("home", &["push", "status"]).await);
}

async fn doctor_check(w: &World, node: &str, name: &str) -> Value {
    let out = w.cli(node, &["doctor", "--json"]).await;
    let v: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|e| panic!("doctor 输出不是 JSON（{e}）：{}", out.stdout));
    v["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).cloned().unwrap_or(Value::Null)
}

fn error_line(stderr: &str) -> Value {
    serde_json::from_str(stderr.lines().last().unwrap_or_default()).unwrap_or(Value::Null)
}

/// 命中 ask 却没人裁决：照常超时拒绝。
async fn timed_out_exec(w: &World, cred: &str) {
    let out = w.cli("laptop", &["--agent", cred, "exec", "home", "--", "echo", "ok"]).await;
    assert_eq!(out.code, 105, "{}", out.stderr);
    assert_eq!(error_line(&out.stderr)["error"], "approval_timeout", "{}", out.stderr);
}

scenario! {
    name: web_push_sends_an_encrypted_vapid_signed_handle_only,
    covers: "R173",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let push = FakePushService::start(&w).await;
        let browser = logged_in(&w, "phone", 42, &["approval.*@**", "node.info@**"]).await;
        w.cli_ok("home", &["approval", "timeout", "30s"]).await;
        let cred = issue(&w, "deploybot", &["term.exec@home"]).await;

        // 打开推送：home 接受这把通行密钥的登记。
        let sub = Subscription::new(&push.url, 7);
        let h = handle(0xa7);
        assert_eq!(sub.register(&browser, "home", &h).await, WebPushResult::Registered);
        // 不合格的订阅一律 107 拒绝（明文 http 只接受回环、密钥长度、句柄格式）。
        let bad = browser.web_push_register("home", "http://push.example.org/x", &b64url(&sub.ua_public()), &b64url(&sub.auth), &b64url(&sub.vapid.to_bytes()), &h).await;
        assert!(matches!(bad, WebPushResult::Refused(_)), "{bad:?}");
        let bad = browser.web_push_register("home", &push.url, "AAAA", &b64url(&sub.auth), &b64url(&sub.vapid.to_bytes()), &h).await;
        assert!(matches!(bad, WebPushResult::Refused(_)), "{bad:?}");
        let bad = browser.web_push_register("home", &push.url, &b64url(&sub.ua_public()), &b64url(&sub.auth), &b64url(&sub.vapid.to_bytes()), "XYZ").await;
        assert!(matches!(bad, WebPushResult::Refused(_)), "{bad:?}");
        let st = wait_target(&w, "phone", |t| t.is_some(), "phone 的网页推送登记").await;
        assert!(web_target(&st, "phone").unwrap()["last"].is_null(), "{st}");
        let c = doctor_check(&w, "home", "push:web:phone").await;
        assert_eq!(c["status"], "ok", "{c}");
        assert!(c["detail"].as_str().unwrap().contains("未测"), "{c}");

        // F173-2：命中 ask，home 向推送服务发出加密、带 VAPID 的推送；解密后只有句柄。网页从收件箱取回单子并放行。
        let args = ["--agent", cred.as_str(), "exec", "home", "--reason", "迁移生产库", "--", "echo", "zq-secret-cmd"];
        let agent = w.cli("laptop", &args);
        let page = async {
            push.wait_for(&w, 1).await;
            let p = push.take(0);
            assert_eq!(sub.decrypt(&p.body), h.as_bytes(), "解密后只有句柄");
            assert_eq!(p.header("content-encoding"), Some("aes128gcm"), "{}", p.raw_head);
            sub.verify_vapid(p.header("authorization").expect("应当带 VAPID 授权"), w.is_real());
            if w.is_real() {
                assert_eq!(p.header("ttl"), Some("60"), "{}", p.raw_head);
                assert_eq!(p.header("urgency"), Some("high"), "{}", p.raw_head);
                assert!(p.header("user-agent").is_none(), "推送不带 User-Agent：{}", p.raw_head);
            }
            let inbox = browser.inbox().await;
            let a = inbox.devices.iter().filter_map(|d| d.digest.approver.as_ref()).flat_map(|a| a.approvals.iter()).next().cloned()
                .expect("网页收件箱里应当有待审批单");
            assert_eq!(a.detail, "echo zq-secret-cmd", "内容经 Nexus 通道取回：{a:?}");
            browser.approval_decide("home", &a.id, Decision::Once).await.expect("应当能放行");
            p
        };
        let (out, p) = tokio::join!(agent, page);
        assert_eq!((out.code, out.stdout.as_str()), (0, "zq-secret-cmd\n"), "{}", out.stderr);

        // 推送服务看到的一切（请求行、头、密文）里没有 agent、命令、资源、理由、设备名、通行密钥名或网络 ID。
        let mut seen = p.raw_head.clone();
        seen.push_str(&String::from_utf8_lossy(&p.body));
        let network = w.cli_ok("laptop", &["status"]).await;
        let mut secrets = vec!["deploybot".to_string(), "zq-secret-cmd".into(), "迁移生产库".into(), "term.exec".into(), "home".into(), "laptop".into(), "phone".into(), h.clone()];
        for key in ["root", "network_id", "node_id"] {
            if let Some(s) = network[key].as_str().filter(|s| s.len() >= 8) {
                secrets.push(s.to_string());
            }
        }
        for s in &secrets {
            assert!(!seen.contains(s.as_str()), "推送里出现了 {s:?}：{seen}");
        }
        // 每次推送用新的临时密钥与盐：同样的句柄，密文不同。
        let st = wait_target(&w, "phone", |t| t.is_some_and(|t| t["last"]["ok"] == true), "最近一次推送成功").await;
        assert!(web_target(&st, "phone").unwrap()["last"]["detail"].as_str().unwrap().contains("已接收"), "{st}");
        let audit = w.cli_ok("home", &["audit"]).await;
        let events = audit["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e["capability"] == "approval.push.register" && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"), "{audit}");
        assert!(events.iter().any(|e| e["capability"] == "approval.push" && e["outcome"] == "allow" && e["principal"]["passkey"] == "phone"), "{audit}");

        // R139 的问题同样推送（同一个句柄，新的密文）。
        let asker = w.cli_ok("laptop", &["agent", "issue", "--label", "asker", "--ttl", "4h", "--grant", "human.ask@home"]).await["credential"].as_str().unwrap().to_string();
        let ask_args = ["--agent", asker.as_str(), "ask-human", "还继续吗？", "--timeout", "2s", "--json"];
        let q = w.cli("home", &ask_args);
        let (out, ()) = tokio::join!(q, push.wait_for(&w, 2));
        assert_eq!(out.code, 124, "没人回答仍是 timeout：{}", out.stderr);
        let p2 = push.take(1);
        assert_eq!(sub.decrypt(&p2.body), h.as_bytes());
        assert_ne!(p2.body, p.body, "每次推送用新的临时密钥与盐");
    },
}

scenario! {
    name: web_push_registrations_go_away_and_lost_push_changes_nothing,
    covers: "R173",
    nodes: ["laptop", "home"],
    real: yes,
    run: |w: World| async move {
        w.network("laptop", &["home"]).await;
        let push = FakePushService::start(&w).await;
        let browser = logged_in(&w, "phone", 43, &["approval.*@**", "node.info@**"]).await;
        w.cli_ok("home", &["approval", "timeout", "2s"]).await;
        let cred = issue(&w, "ci", &["term.exec@home"]).await;
        let sub = Subscription::new(&push.url, 9);
        assert_eq!(sub.register(&browser, "home", &handle(1)).await, WebPushResult::Registered);

        // F173-4：推送服务不可用：审批照常超时拒绝，doctor 说明推送不可用。
        push.set_status(true, false);
        timed_out_exec(&w, &cred).await;
        wait_target(&w, "phone", |t| t.is_some_and(|t| t["last"]["ok"] == false), "记下推送失败").await;
        let c = doctor_check(&w, "home", "push:web:phone").await;
        assert_eq!(c["status"], "warn", "{c}");
        assert!(c["detail"].as_str().unwrap().contains("推送不可用"), "{c}");
        assert!(c["detail"].as_str().unwrap().contains("超时拒绝"), "{c}");
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            !audit["events"].as_array().unwrap().iter().any(|e| e["principal"]["label"] == "ci" && e["outcome"] == "approved"),
            "推送失败不会变成放行：{audit}"
        );
        push.set_status(false, false);

        // F173-3（关闭推送）：网页取消登记后 home 删除登记、不再推送；重新打开用新句柄，旧句柄不再出现。
        assert_eq!(browser.web_push_unregister("home", &push.url).await, WebPushResult::Registered);
        wait_target(&w, "phone", |t| t.is_none(), "删除关闭推送的登记").await;
        let before = push.count();
        timed_out_exec(&w, &cred).await;
        w.run_for(Duration::from_millis(500)).await;
        assert_eq!(push.count(), before, "关闭推送后不再推送");
        assert_eq!(sub.register(&browser, "home", &handle(2)).await, WebPushResult::Registered);
        timed_out_exec(&w, &cred).await;
        push.wait_for(&w, before + 1).await;
        assert_eq!(sub.decrypt(&push.take(before).body), handle(2).as_bytes(), "重新打开后只发新句柄");

        // F173-3（推送服务回 410）：home 删除登记。
        push.set_status(false, true);
        timed_out_exec(&w, &cred).await;
        wait_target(&w, "phone", |t| t.is_none(), "因推送地址失效删除登记").await;
        push.set_status(false, false);

        // F173-3（吊销通行密钥）：登记随之删除，之后不再推送。
        assert_eq!(sub.register(&browser, "home", &handle(3)).await, WebPushResult::Registered);
        wait_target(&w, "phone", |t| t.is_some(), "再次登记").await;
        w.cli_ok("laptop", &["web", "revoke", "phone"]).await;
        wait_target(&w, "phone", |t| t.is_none(), "吊销通行密钥后删除登记").await;
        let count = push.count();
        timed_out_exec(&w, &cred).await;
        w.run_for(Duration::from_millis(500)).await;
        assert_eq!(push.count(), count, "吊销通行密钥后不再推送");

        // 没有审批授权的通行密钥登记不上（撤销审批授权的另一面：授权里没有 approval.* 就不接受、发送前也再核对）。
        let plain = logged_in(&w, "tablet", 44, &["node.info@**"]).await;
        let r = sub.register(&plain, "home", &handle(4)).await;
        let WebPushResult::Refused(why) = r else { panic!("没有审批授权应当被拒：{r:?}") };
        assert!(why.contains("审批授权"), "{why}");
        let audit = w.cli_ok("home", &["audit"]).await;
        assert!(
            audit["events"].as_array().unwrap().iter().any(|e| e["capability"] == "approval.push.register" && e["outcome"] == "deny" && e["principal"]["passkey"] == "tablet"),
            "{audit}"
        );

        // agent 不能动推送：设备不接受 agent 身份的网页推送登记（只认网页登录），push status 也不行。
        let out = w.cli("laptop", &["--agent", &cred, "push", "status", "--json"]).await;
        assert_eq!(out.code, 105, "{}", out.stderr);
    },
}
