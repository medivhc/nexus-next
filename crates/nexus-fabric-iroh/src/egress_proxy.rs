//! 出站代理（R197）：节点所有出站 HTTP(S) 连接共用一个配置与一份 CONNECT 实现。
//!
//! 消费方：iroh 中继与 PKARR（经 endpoint 的 `proxy_url`）、发现服务客户端、
//! UnifiedPush 推送、中继健康检查与中继探测（`discovery.rs` / `pool.rs`）。
//! 解析、认证、超时预算只在这里实现一份，不再各写各的。
//!
//! 配置来源（优先级从高到低）：
//! 1. daemon 参数 `--egress-proxy <env|off|http://…>`；
//! 2. 兼容开关 `NEXUS_RELAY_PROXY_FROM_ENV=1`（等价于 `env`，旧沙箱配方不变）；
//! 3. 未给：直连。
//!
//! 给了代理就必须经代理：解析失败、环境变量缺失、代理不可达或 CONNECT 被拒
//! 都明确报错，绝不静默回退直连（沙箱直连必失败，回退只会掩盖问题）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

/// 出站代理配置：`--egress-proxy` 的取值，内部统一形态。
#[derive(Clone, Default, PartialEq, Eq)]
pub enum EgressProxy {
    /// 未给参数：直连（兼容开关打开时在解析阶段等价于 `Env`）。
    #[default]
    Direct,
    /// `--egress-proxy env`：读 `http_proxy`/`https_proxy` 等环境变量。
    Env,
    /// `--egress-proxy off`：显式直连，兼容开关也不生效。
    Off,
    /// `--egress-proxy http://[user:pass@]host:port`：显式代理地址。
    Url(String),
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EgressProxy({})", self.describe())
    }
}

impl EgressProxy {
    /// 解析 `--egress-proxy` 的参数值：`env` / `off` / `http://…`。
    pub fn parse(spec: &str) -> io::Result<Self> {
        match spec.trim() {
            "env" => Ok(Self::Env),
            "off" => Ok(Self::Off),
            url => {
                // 先按代理地址校验一遍，参数写错在启动时就报，不等第一次出站。
                ProxyEndpoint::parse(url)?;
                Ok(Self::Url(url.to_string()))
            }
        }
    }

    /// 解析成可用的代理端点：`None` 表示直连。
    ///
    /// `Direct` 时看兼容开关 `NEXUS_RELAY_PROXY_FROM_ENV=1`（等价 `Env`）。
    pub fn resolve(&self) -> io::Result<Option<ProxyEndpoint>> {
        match self {
            Self::Off => Ok(None),
            Self::Direct => {
                if std::env::var_os("NEXUS_RELAY_PROXY_FROM_ENV").is_some_and(|v| v == "1") {
                    Self::Env.resolve()
                } else {
                    Ok(None)
                }
            }
            Self::Env => Ok(Some(proxy_from_env()?)),
            Self::Url(url) => Ok(Some(ProxyEndpoint::parse(url)?)),
        }
    }

    /// 给日志/启动参数摘要用的脱敏描述（不带口令）。
    pub fn describe(&self) -> String {
        match self {
            Self::Direct => "direct".into(),
            Self::Env => "env".into(),
            Self::Off => "off".into(),
            Self::Url(url) => ProxyEndpoint::parse(url)
                .map(|p| p.describe())
                .unwrap_or_else(|_| "invalid".into()),
        }
    }
}

/// 从环境变量读代理地址，顺序与 iroh `proxy_from_env` 一致：
/// `HTTP_PROXY` → `http_proxy` → `HTTPS_PROXY` → `https_proxy`。
/// 与 iroh 不同：变量存在但解析不了时明确报错，不跳过换下一个、更不直连。
fn proxy_from_env() -> io::Result<ProxyEndpoint> {
    for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
        if let Some(value) = std::env::var_os(name) {
            let value = value.to_string_lossy();
            if value.trim().is_empty() {
                continue;
            }
            return ProxyEndpoint::parse(value.trim()).map_err(|e| {
                io::Error::new(e.kind(), format!("环境变量 {name} 里的代理地址无效：{e}"))
            });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "要求经代理出站（--egress-proxy env 或 NEXUS_RELAY_PROXY_FROM_ENV=1），但 http_proxy/https_proxy 环境变量都没有设置；不静默直连",
    ))
}

/// 解析后的代理端点。
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    host: String,
    port: u16,
    /// `Proxy-Authorization: Basic …` 的值（已 base64），无认证时为 `None`。
    authorization: Option<String>,
    /// 给 iroh endpoint 的原始 URL（中继/PKARR 用）。
    url: Url,
}

impl std::fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProxyEndpoint({})", self.describe())
    }
}

impl ProxyEndpoint {
    pub fn parse(raw: &str) -> io::Result<Self> {
        let invalid = |msg: &str| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("出站代理地址无效（{msg}）：只支持 http://[user:pass@]host:port 形态的 HTTP CONNECT 代理"))
        };
        let url = Url::parse(raw.trim()).map_err(|_| invalid("解析不了"))?;
        if url.scheme() != "http" {
            return Err(invalid("scheme 必须是 http，代理本身不支持 https/socks5"));
        }
        let host = match url.host().ok_or_else(|| invalid("没有主机"))? {
            url::Host::Ipv6(ip) => ip.to_string(),
            host => host.to_string(),
        };
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("不能带路径、查询串或片段"));
        }
        let port = url.port().unwrap_or(80);
        if port == 0 {
            return Err(invalid("端口不能是 0"));
        }
        let authorization = if url.username().is_empty() && url.password().is_none() {
            None
        } else {
            let user = percent_decode(url.username());
            let pass = percent_decode(url.password().unwrap_or(""));
            Some(format!(
                "Basic {}",
                base64(format!("{user}:{pass}").as_bytes())
            ))
        };
        Ok(Self {
            host,
            port,
            authorization,
            url,
        })
    }

    /// 给 iroh endpoint builder 的代理 URL。
    pub fn url(&self) -> Url {
        self.url.clone()
    }

    /// 脱敏描述：`http://host:port`，有认证时 `http://***@host:port`。
    pub fn describe(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.authorization.is_some() {
            format!("http://***@{host}:{}", self.port)
        } else {
            format!("http://{host}:{}", self.port)
        }
    }

    /// 经代理 CONNECT 到 `host:port`。失败明确报错（带代理地址，不带口令），不回退直连。
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<ProxiedStream> {
        let authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let (mut stream, _resolution) = crate::egress_guard::connect_host(&self.host, self.port)
            .await
            .map_err(|e| {
                if e.to_string().contains("relay_egress_blocked") {
                    return e;
                }
                io::Error::new(
                    e.kind(),
                    format!(
                        "连不上出站代理 {}（目标 {authority}）：{e}；不回退直连",
                        self.describe()
                    ),
                )
            })?;
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
        );
        if let Some(auth) = &self.authorization {
            request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "向出站代理 {} 发 CONNECT 失败（目标 {authority}）：{e}",
                    self.describe()
                ),
            )
        })?;
        // 读响应头（上限 8 KiB）；头之后多读到的字节是隧道数据，留给调用方。
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if head.len() > 8192 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("出站代理 {} 的 CONNECT 响应头过长", self.describe()),
                ));
            }
            let n = stream.read(&mut buf).await.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "读出站代理 {} 的 CONNECT 响应失败（目标 {authority}）：{e}",
                        self.describe()
                    ),
                )
            })?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "出站代理 {} 在 CONNECT 响应前关闭了连接（目标 {authority}）",
                        self.describe()
                    ),
                ));
            }
            head.extend_from_slice(&buf[..n]);
        };
        let status_line = String::from_utf8_lossy(&head[..header_end])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "出站代理 {} 拒绝 CONNECT {authority}：{status_line}；不回退直连",
                    self.describe()
                ),
            ));
        }
        Ok(ProxiedStream {
            prefix: head[header_end..].to_vec(),
            stream,
        })
    }
}

/// 进程级出站代理：daemon 启动时按 `--egress-proxy` 设置，供不在传输层里的
/// 出站 HTTP（如订阅拉取）共用同一配置。未设置时按兼容开关解析。
static GLOBAL: std::sync::OnceLock<Option<ProxyEndpoint>> = std::sync::OnceLock::new();

pub fn set_global(proxy: Option<ProxyEndpoint>) {
    let _ = GLOBAL.set(proxy);
}

pub fn global() -> io::Result<Option<ProxyEndpoint>> {
    match GLOBAL.get() {
        Some(proxy) => Ok(proxy.clone()),
        None => EgressProxy::Direct.resolve(),
    }
}

/// 连接目标：有代理走 CONNECT，没代理直连。所有出站 HTTP 消费方共用。
pub async fn connect(
    proxy: Option<&ProxyEndpoint>,
    host: &str,
    port: u16,
) -> io::Result<ProxiedStream> {
    match proxy {
        Some(proxy) => proxy.connect(host, port).await,
        None => {
            // R292：直连先走 DNS 来源选择（拒绝 VPN 假 DNS）与 socket 保护；失败 fail-closed。
            let (stream, _resolution) = crate::egress_guard::connect_host(host, port).await?;
            Ok(ProxiedStream {
                prefix: Vec::new(),
                stream,
            })
        }
    }
}

/// 经代理出站的超时预算：CONNECT + TLS 比直连慢，至少给 20 秒
/// （与原 rendezvous 的代理预算一致，收拢到这里一份）。
/// 健康检查/探测类短预算：经代理至少 15 秒（CONNECT+TLS 沙箱实测 6.41 秒，
/// 与 vendor iroh net_report 的 proxied probes 15 秒对齐），直连保持原值。
pub fn probe_timeout(proxy: Option<&ProxyEndpoint>, direct: Duration) -> Duration {
    if proxy.is_some() {
        direct.max(Duration::from_secs(15))
    } else {
        direct
    }
}

pub fn request_timeout(proxy: Option<&ProxyEndpoint>, direct: Duration) -> Duration {
    if proxy.is_some() {
        direct.max(Duration::from_secs(20))
    } else {
        direct
    }
}

/// CONNECT 响应头之后多读到的隧道字节 + 底层流。
#[derive(Debug)]
pub struct ProxiedStream {
    prefix: Vec<u8>,
    stream: TcpStream,
}

impl AsyncRead for ProxiedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let rest = self.prefix.split_off(n);
            buf.put_slice(&self.prefix);
            self.prefix = rest;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxiedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    // covers: R197
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 假代理：读 CONNECT 请求头，回 200 后把后续字节原样回显，并报告请求头。
    async fn fake_proxy() -> (u16, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 512];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
            }
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn connect_goes_through_proxy_with_auth() {
        let (port, head_rx) = fake_proxy().await;
        let proxy = ProxyEndpoint::parse(&format!("http://user:p%40ss@127.0.0.1:{port}")).unwrap();
        let mut stream = proxy.connect("discovery.example", 3344).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        let head = head_rx.await.unwrap();
        assert!(
            head.starts_with("CONNECT discovery.example:3344 HTTP/1.1\r\n"),
            "{head}"
        );
        // user:p@ss 的 base64。
        assert!(
            head.contains("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n"),
            "{head}"
        );
        assert_eq!(proxy.describe(), format!("http://***@127.0.0.1:{port}"));
    }

    #[tokio::test]
    async fn proxy_refusal_is_explicit_error_not_direct_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let proxy = ProxyEndpoint::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = proxy.connect("discovery.example", 3344).await.unwrap_err();
        assert!(err.to_string().contains("403"), "{err}");
        assert!(err.to_string().contains("不回退直连"), "{err}");
    }

    #[test]
    fn parse_forms_and_rejects_unsupported() {
        assert_eq!(EgressProxy::parse("env").unwrap(), EgressProxy::Env);
        assert_eq!(EgressProxy::parse("off").unwrap(), EgressProxy::Off);
        assert!(matches!(
            EgressProxy::parse("http://127.0.0.1:3128").unwrap(),
            EgressProxy::Url(_)
        ));
        assert!(EgressProxy::parse("socks5://127.0.0.1:1080").is_err());
        assert!(EgressProxy::parse("https://127.0.0.1:3128").is_err());
        assert!(EgressProxy::parse("not a url").is_err());
        assert_eq!(EgressProxy::Off.resolve().unwrap(), None);
        let resolved = EgressProxy::parse("http://127.0.0.1:3128")
            .unwrap()
            .resolve()
            .unwrap()
            .unwrap();
        assert_eq!(resolved.describe(), "http://127.0.0.1:3128");
    }

    // covers: R197
    #[test]
    fn probe_budget_floor_and_redaction() {
        let proxy = ProxyEndpoint::parse("http://user:secret@127.0.0.1:3128").unwrap();
        // 经代理探针预算至少 15 秒：CONNECT+TLS 实测 6.41 秒，8 秒余量不足。
        assert_eq!(probe_timeout(Some(&proxy), Duration::from_millis(800)), Duration::from_secs(15));
        assert_eq!(probe_timeout(Some(&proxy), Duration::from_secs(8)), Duration::from_secs(15));
        assert_eq!(probe_timeout(None, Duration::from_millis(800)), Duration::from_millis(800));
        assert_eq!(request_timeout(Some(&proxy), Duration::from_secs(5)), Duration::from_secs(20));
        // 脱敏：describe 与 Debug 都不含口令。
        assert!(!proxy.describe().contains("secret"), "{}", proxy.describe());
        assert!(!format!("{proxy:?}").contains("secret"));
    }
}
