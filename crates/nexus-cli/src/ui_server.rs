//! `nexus ui`（R158）：无头主机上的本机网页管理入口，提供与桌面 / Android 相同的管理界面。
//!
//! 安全红线：
//! - 只监听回环地址，非回环的对端连接直接断开；
//! - 每次启动生成随机登录令牌，只在终端打印一次；登录链接用一次就失效，换成只在本进程内有效的会话 Cookie
//!   （HttpOnly、SameSite=Strict）；
//! - 每个请求都校验 `Host`（防 DNS 重绑定）；写接口另外要求同源的 `Origin`（防跨站请求伪造）；
//! - 管理接口只经白名单 [`crate::management::Request`]，并且只连本人控制入口（`ctl.sock`），
//!   从不使用 agent 入口或 agent 凭据。

use crate::management::{self, Request};
use crate::UnixCtl;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const COOKIE: &str = "nexus_ui_session";
const MAX_HEAD: usize = 16 * 1024;
/// 联网策略候选最大的请求体也远小于它。
const MAX_BODY: usize = 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
                   font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
/// 页面用它判断改走同源 HTTP 接口（而不是 Tauri / Android 桥）。
const TRANSPORT_META: &str = "<meta name=\"nexus-transport\" content=\"http\">";

#[derive(Debug)]
pub struct UiError(pub String);

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

struct Sessions {
    /// 登录令牌；用过一次后清空。
    login: Option<String>,
    session: Option<String>,
}

/// 绑定好但还没开始服务的入口。
pub struct UiServer {
    listener: TcpListener,
    port: u16,
    host: String,
    assets: PathBuf,
    data_dir: PathBuf,
    login_token: String,
    sessions: Arc<Mutex<Sessions>>,
}

fn random_hex() -> Result<String, UiError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| UiError(format!("无法生成随机令牌：{e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// 常数时间比较，避免按响应时间猜令牌。
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 找管理界面的页面目录：`--dir`、`NEXUS_UI_DIR`、可执行文件旁边的 `../share/nexus/management`（装到
/// `/usr/local/bin` 时对应 `/usr/local/share/nexus/management`）或 `management`（解开发布包后原地运行）。
pub fn find_assets(dir: Option<&Path>) -> Result<PathBuf, UiError> {
    let env = std::env::var_os("NEXUS_UI_DIR").map(PathBuf::from);
    let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
    find_assets_in(dir, env.as_deref(), exe_dir.as_deref())
}

/// [`find_assets`] 的查找顺序，单独拿出来便于测试。给了 `--dir` 时只看它（指错了就报错，不悄悄换成别处的页面）。
pub fn find_assets_in(dir: Option<&Path>, env: Option<&Path>, exe_dir: Option<&Path>) -> Result<PathBuf, UiError> {
    let candidates: Vec<PathBuf> = match dir {
        Some(dir) => vec![dir.to_path_buf()],
        None => env
            .map(Path::to_path_buf)
            .into_iter()
            .chain(exe_dir.into_iter().flat_map(|d| [d.join("../share/nexus/management"), d.join("management")]))
            .collect(),
    };
    for candidate in &candidates {
        if let Ok(root) = std::fs::canonicalize(candidate) {
            if root.join("index.html").is_file() {
                return Ok(root);
            }
        }
    }
    Err(UiError(
        "找不到管理界面的页面文件（index.html）。发布包里它在 nexus 旁边的 management 目录：原地运行即可，\
         或把它装到 <前缀>/share/nexus/management（例如 nexus 在 /usr/local/bin 时放 /usr/local/share/nexus/management）。\
         从源码运行时先 cd apps/nexus-management && npm ci && npm run build，再用 --dir apps/nexus-management/dist 指定\
         （或设置 NEXUS_UI_DIR）"
            .into(),
    ))
}

impl UiServer {
    /// 只接受回环地址；端口为 0 时由系统挑一个。
    pub async fn bind(listen: SocketAddr, assets: PathBuf, data_dir: PathBuf) -> Result<Self, UiError> {
        if !listen.ip().is_loopback() {
            return Err(UiError(format!("只能监听本机回环地址（127.0.0.1 或 ::1）：{listen}")));
        }
        let listener = TcpListener::bind(listen).await.map_err(|e| UiError(format!("无法监听 {listen}：{e}")))?;
        let port = listener.local_addr().map_err(|e| UiError(e.to_string()))?.port();
        let host = match listen {
            SocketAddr::V4(a) => format!("{}:{port}", a.ip()),
            SocketAddr::V6(a) => format!("[{}]:{port}", a.ip()),
        };
        let login_token = random_hex()?;
        Ok(Self {
            listener,
            port,
            host,
            assets,
            data_dir,
            sessions: Arc::new(Mutex::new(Sessions { login: Some(login_token.clone()), session: None })),
            login_token,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// 只给终端打印一次的登录链接。
    pub fn login_url(&self) -> String {
        format!("http://{}/login?token={}", self.host, self.login_token)
    }

    /// 一直服务到进程结束；会话只在本进程内有效。
    pub async fn run(self) {
        let state = Arc::new(State {
            port: self.port,
            assets: self.assets,
            data_dir: self.data_dir,
            sessions: self.sessions,
        });
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok((stream, peer)) = self.listener.accept().await else { continue };
            // 只监听回环时不会出现，仍然拒绝：防止配置错误把入口暴露出去。
            if !peer.ip().is_loopback() {
                drop(stream);
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle(stream, &state).await;
            });
        }
    }
}

struct State {
    port: u16,
    assets: PathBuf,
    data_dir: PathBuf,
    sessions: Arc<Mutex<Sessions>>,
}

impl State {
    /// DNS 重绑定防护：浏览器按地址栏里的名字发 `Host`，攻击者的域名解析到 127.0.0.1 时也过不了这里。
    fn host_ok(&self, host: Option<&str>) -> bool {
        let Some(host) = host else { return false };
        let port = self.port;
        [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")]
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    fn origin_ok(&self, origin: Option<&str>) -> bool {
        origin.and_then(|o| o.strip_prefix("http://")).is_some_and(|host| self.host_ok(Some(host)))
    }

    fn session_ok(&self, cookie: Option<&str>) -> bool {
        let Some(value) = cookie.and_then(|c| {
            c.split(';').map(str::trim).find_map(|kv| kv.strip_prefix(COOKIE).and_then(|v| v.strip_prefix('=')))
        }) else {
            return false;
        };
        let sessions = self.sessions.lock().expect("会话锁");
        sessions.session.as_deref().is_some_and(|s| same_secret(s, value))
    }

    /// 登录令牌换会话；令牌用过一次就作废。
    fn login(&self, token: &str) -> Option<String> {
        let mut sessions = self.sessions.lock().expect("会话锁");
        let valid = sessions.login.as_deref().is_some_and(|t| same_secret(t, token));
        if !valid {
            return None;
        }
        sessions.login = None;
        let session = random_hex().ok()?;
        sessions.session = Some(session.clone());
        Some(session)
    }
}

pub struct Head {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    /// 读请求头时多读到的请求体开头。
    pub rest: Vec<u8>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

async fn read_head<R: AsyncRead + Unpin>(stream: &mut R) -> std::io::Result<Option<Head>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let Ok(text) = std::str::from_utf8(&buf[..end]) else { return Ok(None) };
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (first.next().unwrap_or_default().to_string(), first.next().unwrap_or_default().to_string());
    let mut headers = HashMap::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { return Ok(None) };
        let name = name.trim().to_ascii_lowercase();
        // 重复的 Host / Origin / Cookie 当成可疑请求拒绝，不猜用哪一个。
        if headers.insert(name, value.trim().to_string()).is_some() {
            return Ok(None);
        }
    }
    Ok(Some(Head { method, target, headers, rest: buf[end + 4..].to_vec() }))
}

async fn respond<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: &str,
    content_type: &str,
    extra: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\nCross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

fn page(title: &str, message: &str) -> Vec<u8> {
    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
         <body><h1>{title}</h1><p>{message}</p></body></html>"
    )
    .into_bytes()
}

const RELOGIN: &str = "登录链接无效、已使用过，或会话已结束。请在主机终端重新运行 nexus ui，用它新打印的链接打开。";

async fn handle(mut stream: TcpStream, state: &State) -> std::io::Result<()> {
    let Ok(Ok(Some(head))) = tokio::time::timeout(READ_TIMEOUT, read_head(&mut stream)).await else {
        return respond(&mut stream, "400 Bad Request", "text/plain; charset=utf-8", &[], b"bad request\n").await;
    };
    if !state.host_ok(head.header("host")) {
        return respond(
            &mut stream,
            "421 Misdirected Request",
            "text/html; charset=utf-8",
            &[],
            &page("地址不被接受", "请用终端打印的 http://127.0.0.1:端口 地址打开（远程用 ssh -L 时两端端口要相同）。"),
        )
        .await;
    }
    let (path, query) = head.target.split_once('?').unwrap_or((head.target.as_str(), ""));
    if head.method == "GET" && path == "/login" {
        let token = query.split('&').find_map(|kv| kv.strip_prefix("token=")).unwrap_or_default();
        return match state.login(token) {
            Some(session) => {
                respond(
                    &mut stream,
                    "303 See Other",
                    "text/plain; charset=utf-8",
                    &[
                        ("Location", "/".into()),
                        ("Set-Cookie", format!("{COOKIE}={session}; Path=/; HttpOnly; SameSite=Strict")),
                    ],
                    b"",
                )
                .await
            }
            None => respond(&mut stream, "403 Forbidden", "text/html; charset=utf-8", &[], &page("无法登录", RELOGIN)).await,
        };
    }
    if !state.session_ok(head.header("cookie")) {
        return respond(&mut stream, "401 Unauthorized", "text/html; charset=utf-8", &[], &page("需要登录", RELOGIN)).await;
    }
    match (head.method.as_str(), path) {
        ("POST", "/api/query") => api_query(&mut stream, state, head).await,
        ("GET" | "HEAD", _) => static_file(&mut stream, state, path, head.method == "HEAD").await,
        _ => respond(&mut stream, "405 Method Not Allowed", "text/plain; charset=utf-8", &[], b"method not allowed\n").await,
    }
}

fn api_error(code: &str, message: &str) -> Vec<u8> {
    json!({ "ok": false, "error": { "code": code, "message": message } }).to_string().into_bytes()
}

async fn api_query(stream: &mut TcpStream, state: &State, head: Head) -> std::io::Result<()> {
    const JSON: &str = "application/json; charset=utf-8";
    // 跨站请求伪造：写接口只接受本页面自己发出的请求。
    let same_site = head.header("sec-fetch-site").is_none_or(|s| s == "same-origin");
    if !state.origin_ok(head.header("origin")) || !same_site {
        return respond(stream, "403 Forbidden", JSON, &[], &api_error("bad_origin", "请求来源不是本管理页面")).await;
    }
    if !head.header("content-type").is_some_and(|t| t.split(';').next().is_some_and(|t| t.trim() == "application/json")) {
        return respond(stream, "415 Unsupported Media Type", JSON, &[], &api_error("bad_request", "只接受 JSON")).await;
    }
    let Some(length) = head.header("content-length").and_then(|v| v.parse::<usize>().ok()).filter(|n| *n <= MAX_BODY) else {
        return respond(stream, "413 Payload Too Large", JSON, &[], &api_error("bad_request", "请求体缺少长度或太大")).await;
    };
    let mut body = head.rest;
    if body.len() > length {
        return respond(stream, "400 Bad Request", JSON, &[], &api_error("bad_request", "请求体长度不符")).await;
    }
    let mut remaining = vec![0u8; length - body.len()];
    match tokio::time::timeout(READ_TIMEOUT, stream.read_exact(&mut remaining)).await {
        Ok(Ok(_)) => body.extend_from_slice(&remaining),
        _ => return respond(stream, "400 Bad Request", JSON, &[], &api_error("bad_request", "请求体不完整")).await,
    }
    let request: Request = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return respond(stream, "400 Bad Request", JSON, &[], &api_error("unsupported_operation", "不支持的管理操作")).await,
    };
    // 只连本人控制入口，从不带 agent 凭据（R16 权限隔离）。
    let ctl = UnixCtl::new(&state.data_dir, None);
    let reply: Value = match management::query_in_dir(&state.data_dir, &ctl, request).await {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(error) => json!({ "ok": false, "error": error }),
    };
    respond(stream, "200 OK", JSON, &[], reply.to_string().as_bytes()).await
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// 只给页面目录里的文件；路径只允许常见字符，不允许 `..`，解析后必须仍在目录内。
fn resolve(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !rel.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return None;
    }
    let full = std::fs::canonicalize(root.join(rel)).ok()?;
    (full.starts_with(root) && full.is_file()).then_some(full)
}

async fn static_file(stream: &mut TcpStream, state: &State, path: &str, head_only: bool) -> std::io::Result<()> {
    let Some(file) = resolve(&state.assets, path) else {
        return respond(stream, "404 Not Found", "text/plain; charset=utf-8", &[], b"not found\n").await;
    };
    let Ok(mut body) = std::fs::read(&file) else {
        return respond(stream, "404 Not Found", "text/plain; charset=utf-8", &[], b"not found\n").await;
    };
    if file.file_name().is_some_and(|n| n == "index.html") {
        let html = String::from_utf8_lossy(&body).replacen("<head>", &format!("<head>{TRANSPORT_META}"), 1);
        body = html.into_bytes();
    }
    let ctype = content_type(&file);
    if head_only {
        body.clear();
    }
    respond(stream, "200 OK", ctype, &[], &body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State {
            port: 4321,
            assets: PathBuf::from("/nonexistent"),
            data_dir: PathBuf::from("/nonexistent"),
            sessions: Arc::new(Mutex::new(Sessions { login: Some("a".repeat(64)), session: None })),
        }
    }

    #[test]
    fn host_and_origin_must_name_this_loopback_port() {
        let s = state();
        assert!(s.host_ok(Some("127.0.0.1:4321")));
        assert!(s.host_ok(Some("LOCALHOST:4321")));
        assert!(s.host_ok(Some("[::1]:4321")));
        for bad in ["evil.example:4321", "127.0.0.1:4322", "127.0.0.1", "127.0.0.1.nip.io:4321", ""] {
            assert!(!s.host_ok(Some(bad)), "{bad}");
        }
        assert!(!s.host_ok(None));
        assert!(s.origin_ok(Some("http://127.0.0.1:4321")));
        for bad in ["null", "https://127.0.0.1:4321", "http://evil.example:4321", "http://127.0.0.1:4321/x"] {
            assert!(!s.origin_ok(Some(bad)), "{bad}");
        }
        assert!(!s.origin_ok(None));
    }

    #[test]
    fn login_token_is_single_use_and_session_cookie_must_match() {
        let s = state();
        assert!(s.login("b").is_none());
        assert!(s.login(&"b".repeat(64)).is_none());
        let session = s.login(&"a".repeat(64)).expect("first use");
        assert!(s.login(&"a".repeat(64)).is_none(), "second use");
        assert!(s.session_ok(Some(&format!("x=1; {COOKIE}={session}"))));
        assert!(!s.session_ok(Some(&format!("{COOKIE}={}", "0".repeat(64)))));
        assert!(!s.session_ok(Some("other=1")));
        assert!(!s.session_ok(None));
    }

    /// 发布包附带页面（R158）：`--dir` 优先且不回退；其次 `NEXUS_UI_DIR`；再其次可执行文件旁的
    /// `../share/nexus/management`（安装布局），最后 `management`（解开发布包原地运行）。
    #[test]
    fn page_directory_lookup_order() {
        let tmp = tempfile::tempdir().unwrap();
        let mk = |rel: &str| {
            let d = tmp.path().join(rel);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("index.html"), rel).unwrap();
            std::fs::canonicalize(d).unwrap()
        };
        let exe = tmp.path().join("prefix/bin");
        std::fs::create_dir_all(&exe).unwrap();
        let none = |dir: Option<&Path>, env: Option<&Path>, exe: Option<&Path>| find_assets_in(dir, env, exe).is_err();
        assert!(none(None, None, Some(&exe)), "什么都没有时报错");
        assert!(none(None, None, None));
        let beside = mk("prefix/bin/management");
        assert_eq!(find_assets_in(None, None, Some(&exe)).unwrap(), beside);
        let installed = mk("prefix/share/nexus/management");
        assert_eq!(find_assets_in(None, None, Some(&exe)).unwrap(), installed, "安装布局优先于旁边的目录");
        let env = mk("env-ui");
        assert_eq!(find_assets_in(None, Some(&env), Some(&exe)).unwrap(), env);
        let explicit = mk("explicit");
        assert_eq!(find_assets_in(Some(&explicit), Some(&env), Some(&exe)).unwrap(), explicit);
        // --dir 指错了不回退到别处；NEXUS_UI_DIR 指错了才继续往下找。
        let missing = tmp.path().join("missing");
        assert!(none(Some(&missing), Some(&env), Some(&exe)));
        assert_eq!(find_assets_in(None, Some(&missing), Some(&exe)).unwrap(), installed);
        // 目录里没有 index.html 不算。
        std::fs::remove_file(installed.join("index.html")).unwrap();
        assert_eq!(find_assets_in(None, None, Some(&exe)).unwrap(), beside);
    }

    #[test]
    fn static_paths_stay_inside_the_page_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<html><head></head></html>").unwrap();
        std::fs::create_dir(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("assets/app-1.js"), "x").unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        assert!(resolve(&root, "/").is_some());
        assert!(resolve(&root, "/assets/app-1.js").is_some());
        for bad in ["/../etc/passwd", "/assets/../index.html", "//etc/passwd", "/%2e%2e/x", "/assets/missing.js"] {
            assert!(resolve(&root, bad).is_none(), "{bad}");
        }
    }
}
