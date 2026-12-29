//! 原生单进程现代代理出站协议栈（R407 / F407-1）。
//!
//! Experimental only. Legacy proxy remains unchanged.
//! Trojan enforces strict TLS certificate/SNI verification (`allow_insecure_tls: true` fails closed);
//! Shadowsocks remains quarantined pending verified interoperability and backpressure.
//! Outbound protocols:
//! - `Direct`：直连目标 TCP；
//! - `Socks5`：RFC 1928 + RFC 1929 账号密码鉴权；
//! - `HttpConnect`：HTTP/1.1 `CONNECT` 隧道；
//! - `Trojan`：严格证书校验 TLS 1.2/1.3 + SHA-224 hex 口令认证隧道（支持单跳与多跳链）；
//! - `ShadowsocksAead`：SIP004/SIP007 AEAD（隔离态，待外部互操作与安全评审）；
//! - `Vless`：VLESS v0 无状态轻量隧道头。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use ring::hkdf::{Prk, Salt, HKDF_SHA256};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::ClientConfig;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const SS_TAG_LEN: usize = 16;
const SS_SALT_LEN: usize = 32;
const SS_NONCE_LEN: usize = 12;
const SS_MAX_CHUNK: usize = 0x3fff;

/// Trojan TCP 连接 + TLS 握手 + 请求头写出的默认总超时上限（防止慢速/黑洞上游无限挂起）。
pub const TROJAN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// 代理目标地址（域名 / IPv4 / IPv6 + 端口）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddr {
    pub host: String,
    pub port: u16,
}

impl TargetAddr {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn host_port(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// 编码 SOCKS5 / Trojan / Shadowsocks 通用地址头：`ATYP | ADDR | PORT(be16)`。
    pub fn encode_socks_addr(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.host.len() + 4);
        if let Ok(ip4) = self.host.parse::<Ipv4Addr>() {
            out.push(0x01);
            out.extend_from_slice(&ip4.octets());
        } else if let Ok(ip6) = self.host.parse::<Ipv6Addr>() {
            out.push(0x04);
            out.extend_from_slice(&ip6.octets());
        } else {
            let b = self.host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid target domain length",
                ));
            }
            out.push(0x03);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        Ok(out)
    }

    /// 编码 VLESS v0 地址头：`PORT(be16) | ATYP(1=v4,2=domain,3=v6) | ADDR`。
    pub fn encode_vless_addr(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.host.len() + 4);
        out.extend_from_slice(&self.port.to_be_bytes());
        if let Ok(ip4) = self.host.parse::<Ipv4Addr>() {
            out.push(0x01);
            out.extend_from_slice(&ip4.octets());
        } else if let Ok(ip6) = self.host.parse::<Ipv6Addr>() {
            out.push(0x03);
            out.extend_from_slice(&ip6.octets());
        } else {
            let b = self.host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid vless domain length",
                ));
            }
            out.push(0x02);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        Ok(out)
    }
}

/// Shadowsocks AEAD 算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl SsCipher {
    fn algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// 原生单进程出站节点规格。
#[derive(Clone)]
pub enum OutboundSpec {
    Direct,
    Socks5 {
        addr: SocketAddr,
        username: Option<String>,
        password: Option<String>,
    },
    HttpConnect {
        addr: SocketAddr,
        basic_auth: Option<String>,
    },
    Trojan {
        addr: SocketAddr,
        sni: String,
        password: String,
        allow_insecure_tls: bool,
    },
    ShadowsocksAead {
        addr: SocketAddr,
        cipher: SsCipher,
        password: String,
    },
    Vless {
        addr: SocketAddr,
        uuid: [u8; 16],
    },
}

impl std::fmt::Debug for OutboundSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Socks5 { addr, .. } => f.debug_struct("Socks5")
                .field("addr", addr).field("credentials", &"[redacted]").finish(),
            Self::HttpConnect { addr, .. } => f.debug_struct("HttpConnect")
                .field("addr", addr).field("basic_auth", &"[redacted]").finish(),
            Self::Trojan { addr, sni, allow_insecure_tls, .. } => f.debug_struct("Trojan")
                .field("addr", addr).field("sni", sni)
                .field("password", &"[redacted]").field("allow_insecure_tls", allow_insecure_tls).finish(),
            Self::ShadowsocksAead { addr, cipher, .. } => f.debug_struct("ShadowsocksAead")
                .field("addr", addr).field("cipher", cipher).field("password", &"[redacted]").finish(),
            Self::Vless { addr, .. } => f.debug_struct("Vless")
                .field("addr", addr).field("uuid", &"[redacted]").finish(),
        }
    }
}

impl OutboundSpec {
    /// 返回代理服务器监听地址（`Direct` 无上游服务器地址）。
    pub fn server_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct => None,
            Self::Socks5 { addr, .. }
            | Self::HttpConnect { addr, .. }
            | Self::Trojan { addr, .. }
            | Self::ShadowsocksAead { addr, .. }
            | Self::Vless { addr, .. } => Some(*addr),
        }
    }

    pub fn is_quarantined(&self) -> bool {
        matches!(
            self,
            Self::ShadowsocksAead { .. }
                | Self::Trojan {
                    allow_insecure_tls: true,
                    ..
                }
        )
    }
}

/// 统一的异步字节流（供 `tokio::io::copy_bidirectional` 零封装转发）。
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

pub type BoxedProxyStream = Box<dyn ProxyStream>;

/// 计算 Trojan 密码的 SHA-224 小写十六进制摘要（56 字节）。
pub fn trojan_password_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut s = String::with_capacity(56);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

// Validate wire-safe target syntax without resolving a remote DNS name.
// Direct/HTTP accept bracketed IPv6; binary address protocols require a bare IP.
fn validate_target(target: &TargetAddr, bracketed_ipv6: bool) -> io::Result<()> {
    let host = target.host.as_str();
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "invalid outbound target");
    if target.port == 0 || host.is_empty() || host.len() > 255
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad());
    }
    if host.contains(':') {
        if host.parse::<Ipv6Addr>().is_ok() {
            return Ok(());
        }
        if bracketed_ipv6 && host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.parse::<Ipv6Addr>().is_ok())
        {
            return Ok(());
        }
        return Err(bad());
    }
    if host.chars().any(|c| matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']')) {
        return Err(bad());
    }
    Ok(())
}

fn validate_hop(spec: &OutboundSpec, target: &TargetAddr) -> io::Result<()> {
    if spec.server_addr().is_some_and(|addr| addr.port() == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid outbound server port"));
    }
    validate_target(target, matches!(spec, OutboundSpec::Direct | OutboundSpec::HttpConnect { .. }))?;
    match spec {
        OutboundSpec::Socks5 { username, password, .. } => {
            if username.as_ref().is_some_and(|s| s.len() > 255)
                || password.as_ref().is_some_and(|s| s.len() > 255)
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "socks5 credential too long"));
            }
            target.encode_socks_addr()?;
        }
        OutboundSpec::HttpConnect { basic_auth, .. } => {
            if basic_auth.as_ref().is_some_and(|s| s.is_empty() ||
                !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
            {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP Basic authentication token"));
            }
        }
        OutboundSpec::Vless { .. } => { target.encode_vless_addr()?; }
        OutboundSpec::Trojan { .. } | OutboundSpec::ShadowsocksAead { .. } => { target.encode_socks_addr()?; }
        OutboundSpec::Direct => {}
    }
    Ok(())
}

/// 在打开任何套接字前校验 Trojan 参数并构造原子请求头，绝不泄露明文口令或摘要。
fn validate_trojan_request(
    sni: &str,
    password: &str,
    allow_insecure_tls: bool,
    target: &TargetAddr,
) -> io::Result<(ServerName<'static>, Vec<u8>)> {
    if allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "trojan with allow_insecure_tls=true is rejected fail-closed; strict TLS verification is mandatory",
        ));
    }
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trojan password must not be empty",
        ));
    }
    if sni.is_empty() || sni != sni.trim() || sni.bytes().any(|b| b.is_ascii_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid trojan sni",
        ));
    }
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid trojan sni"))?;
    validate_target(target, false)?;
    let encoded_target = target.encode_socks_addr()?;
    let mut req = Vec::with_capacity(56 + 2 + 1 + encoded_target.len() + 2);
    req.extend_from_slice(trojan_password_hex(password).as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(0x01); // CONNECT
    req.extend_from_slice(&encoded_target);
    req.extend_from_slice(b"\r\n");
    Ok((server_name, req))
}

async fn trojan_handshake_on_stream<S>(
    stream: S,
    server_name: ServerName<'static>,
    req: &[u8],
    tls_cfg: Arc<ClientConfig>,
    timeout: Duration,
) -> io::Result<BoxedProxyStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::time::timeout(timeout, async move {
        let mut tls = TlsConnector::from(tls_cfg)
            .connect(server_name, stream)
            .await
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("trojan tls handshake failed: {}", e.kind()),
                )
            })?;
        tls.write_all(req).await?;
        tls.flush().await?;
        Ok::<BoxedProxyStream, io::Error>(Box::new(tls))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "trojan handshake timed out"))?
}

/// 以严格 X.509 证书链与 SNI 校验拨号 Trojan 出站（支持附加受信任私有 CA 根证书与显式超时）。
///
/// 永远不会跳过证书或签名校验；参数校验失败时在打开 TCP 套接字前即 fail-closed 返回错误。
pub async fn dial_trojan_with_roots(
    addr: SocketAddr,
    sni: &str,
    password: &str,
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    if addr.port() == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid outbound server port"));
    }
    let (server_name, req) = validate_trojan_request(sni, password, false, target)?;
    let tls_cfg = make_strict_tls_client_config(extra_roots)?;
    let deadline = tokio::time::Instant::now().checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid trojan timeout"))?;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "trojan connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "trojan handshake timed out",
        ));
    }
    trojan_handshake_on_stream(tcp, server_name, &req, tls_cfg, remaining).await
}

/// Experimental native outbound; quarantined protocols fail before opening a socket.
pub async fn dial_outbound(
    spec: &OutboundSpec,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    if spec.is_quarantined() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "quarantined outbound (Shadowsocks or insecure Trojan TLS) rejected fail-closed",
        ));
    }
    // Direct keeps its established address/OS resolver behavior (including
    // scoped IPv6). The new framing preflight applies only to wire protocols.
    if !matches!(spec, OutboundSpec::Direct) {
        validate_hop(spec, target)?;
    }
    dial_outbound_unchecked(spec, target).await
}

/// 有序多跳代理链拨号（`hop_0 -> hop_1 -> ... -> target`）。
///
/// 在打开任何套接字前预检全链合法性：拒绝空链、拒绝链内含隔离协议或 `Direct`、
/// 并在拨号前校验每一跳参数，含 Trojan 时整个链共享一个握手时间预算，绝不静默缩成单跳。
pub async fn dial_outbound_chain(
    specs: &[OutboundSpec],
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    dial_outbound_chain_with_roots(specs, target, &[], TROJAN_HANDSHAKE_TIMEOUT).await
}

async fn dial_outbound_chain_with_roots(
    specs: &[OutboundSpec],
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    trojan_timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    let dial = dial_outbound_chain_inner(specs, target, extra_roots, trojan_timeout);
    if specs.iter().any(|spec| matches!(spec, OutboundSpec::Trojan { .. })) {
        tokio::time::timeout(trojan_timeout, dial)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "outbound chain timed out"))?
    } else {
        // Preserve the existing non-Trojan chain timeout policy.
        dial.await
    }
}

async fn dial_outbound_chain_inner(
    specs: &[OutboundSpec],
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    trojan_timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    if specs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty outbound chain",
        ));
    }
    if specs.len() == 1 {
        if let OutboundSpec::Trojan {
            addr,
            sni,
            password,
            allow_insecure_tls,
        } = &specs[0]
        {
            if *allow_insecure_tls {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "quarantined outbound is not allowed in proxy chain",
                ));
            }
            return dial_trojan_with_roots(
                *addr,
                sni,
                password,
                target,
                extra_roots,
                trojan_timeout,
            )
            .await;
        }
        return dial_outbound(&specs[0], target).await;
    }
    for spec in specs {
        if spec.is_quarantined() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "quarantined outbound is not allowed in proxy chain",
            ));
        }
        if spec.server_addr().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Direct outbound cannot appear inside a multi-hop proxy chain",
            ));
        }
    }
    // 在打开第 0 跳套接字前预检所有跳的参数与目标地址合法性。
    let mut prevalidated_trojan: Vec<Option<(ServerName<'static>, Vec<u8>)>> =
        Vec::with_capacity(specs.len());
    for (idx, spec) in specs.iter().enumerate() {
        let hop_target = if idx + 1 < specs.len() {
            let next_addr = specs[idx + 1].server_addr().expect("validated above");
            TargetAddr::new(next_addr.ip().to_string(), next_addr.port())
        } else {
            target.clone()
        };
        validate_hop(spec, &hop_target)?;
        if let OutboundSpec::Trojan {
            sni,
            password,
            allow_insecure_tls,
            ..
        } = spec
        {
            prevalidated_trojan.push(Some(validate_trojan_request(
                sni,
                password,
                *allow_insecure_tls,
                &hop_target,
            )?));
        } else {
            prevalidated_trojan.push(None);
        }
    }

    let has_trojan = prevalidated_trojan.iter().any(Option::is_some);
    let shared_tls_cfg = if has_trojan {
        Some(make_strict_tls_client_config(extra_roots)?)
    } else {
        None
    };

    // 第 0 跳连接至第 1 跳代理地址
    let hop1_addr = specs[1].server_addr().expect("validated above");
    let first_target = TargetAddr::new(hop1_addr.ip().to_string(), hop1_addr.port());
    let mut stream = if let OutboundSpec::Trojan {
        addr,
        sni,
        password,
        ..
    } = &specs[0]
    {
        dial_trojan_with_roots(
            *addr,
            sni,
            password,
            &first_target,
            extra_roots,
            trojan_timeout,
        )
        .await?
    } else {
        dial_outbound(&specs[0], &first_target).await?
    };

    // 后续每一跳在既有隧道流上执行协议握手，指向下一跳地址或最终目标
    for idx in 1..specs.len() {
        let next_target = if idx + 1 < specs.len() {
            let next_addr = specs[idx + 1].server_addr().expect("validated above");
            TargetAddr::new(next_addr.ip().to_string(), next_addr.port())
        } else {
            target.clone()
        };
        match &specs[idx] {
            OutboundSpec::Socks5 {
                username, password, ..
            } => {
                socks5_handshake(
                    &mut stream,
                    &next_target,
                    username.as_deref(),
                    password.as_deref(),
                )
                .await?;
            }
            OutboundSpec::HttpConnect { basic_auth, .. } => {
                http_connect_handshake(&mut stream, &next_target, basic_auth.as_deref()).await?;
            }
            OutboundSpec::Vless { uuid, .. } => {
                vless_handshake(&mut stream, &next_target, uuid).await?;
            }
            OutboundSpec::Trojan { .. } => {
                let (server_name, req) = prevalidated_trojan[idx]
                    .take()
                    .expect("prevalidated trojan hop");
                let tls_cfg = Arc::clone(shared_tls_cfg.as_ref().expect("tls cfg"));
                stream =
                    trojan_handshake_on_stream(stream, server_name, &req, tls_cfg, trojan_timeout)
                        .await?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported hop protocol in multi-hop proxy chain",
                ));
            }
        }
    }
    Ok(stream)
}

// Internal entry point. Public callers must pass the quarantine checks above.
async fn dial_outbound_unchecked(
    spec: &OutboundSpec,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    match spec {
        OutboundSpec::Direct => {
            let s = TcpStream::connect(target.host_port()).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
        OutboundSpec::Socks5 {
            addr,
            username,
            password,
        } => {
            let mut s = TcpStream::connect(addr).await?;
            let _ = s.set_nodelay(true);
            socks5_handshake(&mut s, target, username.as_deref(), password.as_deref()).await?;
            Ok(Box::new(s))
        }
        OutboundSpec::HttpConnect { addr, basic_auth } => {
            let mut s = TcpStream::connect(addr).await?;
            let _ = s.set_nodelay(true);
            http_connect_handshake(&mut s, target, basic_auth.as_deref()).await?;
            Ok(Box::new(s))
        }
        OutboundSpec::Trojan {
            addr,
            sni,
            password,
            allow_insecure_tls,
        } => {
            if *allow_insecure_tls {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "trojan with allow_insecure_tls=true is rejected fail-closed",
                ));
            }
            dial_trojan_with_roots(*addr, sni, password, target, &[], TROJAN_HANDSHAKE_TIMEOUT)
                .await
        }
        OutboundSpec::ShadowsocksAead {
            addr,
            cipher,
            password,
        } => {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let mut ss = SsAeadStream::connect(tcp, *cipher, password).await?;
            let addr_hdr = target.encode_socks_addr()?;
            ss.write_all(&addr_hdr).await?;
            ss.flush().await?;
            Ok(Box::new(ss))
        }
        OutboundSpec::Vless { addr, uuid } => {
            let mut tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            vless_handshake(&mut tcp, target, uuid).await?;
            Ok(Box::new(tcp))
        }
    }
}

async fn vless_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &TargetAddr,
    uuid: &[u8; 16],
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(24 + target.host.len());
    hdr.push(0x00); // VLESS version 0
    hdr.extend_from_slice(uuid);
    hdr.push(0x00); // addons length 0
    hdr.push(0x01); // TCP command
    hdr.extend_from_slice(&target.encode_vless_addr()?);
    stream.write_all(&hdr).await?;
    stream.flush().await?;
    // 读取 VLESS 响应头（version(1) + addon_len(1) + addons）
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid vless response version",
        ));
    }
    if resp[1] > 0 {
        let mut skip = vec![0u8; resp[1] as usize];
        stream.read_exact(&mut skip).await?;
    }
    Ok(())
}

async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    target: &TargetAddr,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<()> {
    let want_auth = username.is_some() || password.is_some();
    if want_auth {
        s.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a socks5 server",
        ));
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socks5 credential too long",
                ));
            }
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            s.write_all(&auth).await?;
            let mut ares = [0u8; 2];
            s.read_exact(&mut ares).await?;
            if ares[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socks5 auth failed",
                ));
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socks5 auth method rejected",
            ));
        }
    }
    let mut req = Vec::with_capacity(8 + target.host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    req.extend_from_slice(&target.encode_socks_addr()?);
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("socks5 connect failed: rep={}", hdr[1]),
        ));
    }
    skip_socks_addr(s, hdr[3]).await?;
    Ok(())
}

pub(crate) async fn skip_socks_addr<R: AsyncRead + Unpin>(r: &mut R, atyp: u8) -> io::Result<()> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
        }
        0x04 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            r.read_exact(&mut buf).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid socks5 atyp",
            ));
        }
    }
    Ok(())
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    target: &TargetAddr,
    basic_auth: Option<&str>,
) -> io::Result<()> {
    let hp = target.host_port();
    let mut req = format!("CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n");
    if let Some(auth) = basic_auth {
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while buf.len() < 4096 {
        s.read_exact(&mut b).await?;
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !buf.ends_with(b"\r\n\r\n") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP CONNECT response"));
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP CONNECT response");
    let end = buf.windows(2).position(|part| part == b"\r\n").ok_or_else(invalid)?;
    let line = &buf[..end];
    // Status-line = HTTP-version SP status-code SP [reason-phrase].
    // Do not parse an arbitrary whitespace-delimited or lossy UTF-8 string.
    if line.len() < 13
        || (&line[..8] != b"HTTP/1.0" && &line[..8] != b"HTTP/1.1")
        || line[8] != b' '
        || !line[9..12].iter().all(u8::is_ascii_digit)
        || line[12] != b' '
        || !line[13..].iter().all(|b| matches!(*b, b'\t' | b' '..=b'~' | 0x80..=0xff))
    {
        return Err(invalid());
    }
    if &line[9..12] != b"200" {
        // Never echo untrusted upstream status text: it may contain credentials.
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "http connect rejected"));
    }
    Ok(())
}

// ============================================================================
// Shadowsocks AEAD (SIP004/SIP007) 流加密封装
// ============================================================================

/// 由密码按 EVP_BytesToKey(MD5-free BLAKE3 兼容 32B 派生) 生成主密钥。
pub fn ss_derive_master_key(password: &str) -> [u8; 32] {
    blake3::derive_key("nexus/proxy/ss-aead-master-key", password.as_bytes())
}

fn ss_derive_subkey(master_key: &[u8; 32], salt: &[u8; SS_SALT_LEN]) -> io::Result<[u8; 32]> {
    let prk: Prk = Salt::new(HKDF_SHA256, salt).extract(master_key);
    let okm = prk
        .expand(&[b"ss-subkey"], HKDF_SHA256)
        .map_err(|_| io::Error::other("ss hkdf expand"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("ss hkdf fill"))?;
    Ok(out)
}

fn inc_le_nonce(nonce: &mut [u8; SS_NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

fn make_aead_key(cipher: SsCipher, key: &[u8; 32]) -> io::Result<LessSafeKey> {
    let u =
        UnboundKey::new(cipher.algorithm(), key).map_err(|_| io::Error::other("ss unbound key"))?;
    Ok(LessSafeKey::new(u))
}

/// 双向加密 Shadowsocks AEAD TCP 流（客户端/服务端共用）。
struct SsAeadStream {
    inner: TcpStream,
    cipher: SsCipher,
    master_key: [u8; 32],
    enc_key: LessSafeKey,
    enc_nonce: [u8; SS_NONCE_LEN],
    enc_buf: Vec<u8>,
    enc_pos: usize,
    dec_key: Option<LessSafeKey>,
    dec_nonce: [u8; SS_NONCE_LEN],
    dec_buf: Vec<u8>,
    dec_pos: usize,
    raw_in: Vec<u8>,
}

impl SsAeadStream {
    async fn connect(mut inner: TcpStream, cipher: SsCipher, password: &str) -> io::Result<Self> {
        let master_key = ss_derive_master_key(password);
        let mut salt = [0u8; SS_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| io::Error::other("getrandom failed"))?;
        let subkey = ss_derive_subkey(&master_key, &salt)?;
        let enc_key = make_aead_key(cipher, &subkey)?;
        inner.write_all(&salt).await?;
        Ok(Self {
            inner,
            cipher,
            master_key,
            enc_key,
            enc_nonce: [0u8; SS_NONCE_LEN],
            enc_buf: Vec::new(),
            enc_pos: 0,
            dec_key: None,
            dec_nonce: [0u8; SS_NONCE_LEN],
            dec_buf: Vec::new(),
            dec_pos: 0,
            raw_in: Vec::new(),
        })
    }

    #[cfg(test)]
    async fn accept(mut inner: TcpStream, cipher: SsCipher, password: &str) -> io::Result<Self> {
        let master_key = ss_derive_master_key(password);
        let mut peer_salt = [0u8; SS_SALT_LEN];
        inner.read_exact(&mut peer_salt).await?;
        let dec_sub = ss_derive_subkey(&master_key, &peer_salt)?;
        let dec_key = make_aead_key(cipher, &dec_sub)?;

        let mut our_salt = [0u8; SS_SALT_LEN];
        getrandom::fill(&mut our_salt).map_err(|_| io::Error::other("getrandom failed"))?;
        let enc_sub = ss_derive_subkey(&master_key, &our_salt)?;
        let enc_key = make_aead_key(cipher, &enc_sub)?;
        inner.write_all(&our_salt).await?;

        Ok(Self {
            inner,
            cipher,
            master_key,
            enc_key,
            enc_nonce: [0u8; SS_NONCE_LEN],
            enc_buf: Vec::new(),
            enc_pos: 0,
            dec_key: Some(dec_key),
            dec_nonce: [0u8; SS_NONCE_LEN],
            dec_buf: Vec::new(),
            dec_pos: 0,
            raw_in: Vec::new(),
        })
    }

    fn seal_chunk(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let len_val = data.len() as u16;
        let mut len_buf = len_val.to_be_bytes().to_vec();
        let n1 = Nonce::assume_unique_for_key(self.enc_nonce);
        inc_le_nonce(&mut self.enc_nonce);
        let tag1 = self
            .enc_key
            .seal_in_place_separate_tag(n1, Aad::empty(), &mut len_buf)
            .map_err(|_| io::Error::other("ss seal len"))?;

        let mut payload = data.to_vec();
        let n2 = Nonce::assume_unique_for_key(self.enc_nonce);
        inc_le_nonce(&mut self.enc_nonce);
        let tag2 = self
            .enc_key
            .seal_in_place_separate_tag(n2, Aad::empty(), &mut payload)
            .map_err(|_| io::Error::other("ss seal body"))?;

        let mut out = Vec::with_capacity(2 + SS_TAG_LEN + payload.len() + SS_TAG_LEN);
        out.extend_from_slice(&len_buf);
        out.extend_from_slice(tag1.as_ref());
        out.extend_from_slice(&payload);
        out.extend_from_slice(tag2.as_ref());
        Ok(out)
    }

    fn try_open_chunk(&mut self) -> io::Result<bool> {
        if self.dec_key.is_none() {
            if self.raw_in.len() < SS_SALT_LEN {
                return Ok(false);
            }
            let mut salt = [0u8; SS_SALT_LEN];
            salt.copy_from_slice(&self.raw_in[..SS_SALT_LEN]);
            self.raw_in.drain(..SS_SALT_LEN);
            let sub = ss_derive_subkey(&self.master_key, &salt)?;
            self.dec_key = Some(make_aead_key(self.cipher, &sub)?);
        }
        let len_hdr = 2 + SS_TAG_LEN;
        if self.raw_in.len() < len_hdr {
            return Ok(false);
        }
        let dec_key = self.dec_key.as_ref().unwrap();
        let mut hdr_copy = self.raw_in[..len_hdr].to_vec();
        let n1 = Nonce::assume_unique_for_key(self.dec_nonce);
        let len_pt = dec_key
            .open_in_place(n1, Aad::empty(), &mut hdr_copy)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss bad len tag"))?;
        let chunk_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        if chunk_len > SS_MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss chunk exceeds max",
            ));
        }
        let body_total = chunk_len + SS_TAG_LEN;
        if self.raw_in.len() < len_hdr + body_total {
            return Ok(false);
        }
        inc_le_nonce(&mut self.dec_nonce);
        let mut body_copy = self.raw_in[len_hdr..len_hdr + body_total].to_vec();
        self.raw_in.drain(..len_hdr + body_total);
        let n2 = Nonce::assume_unique_for_key(self.dec_nonce);
        inc_le_nonce(&mut self.dec_nonce);
        let pt = dec_key
            .open_in_place(n2, Aad::empty(), &mut body_copy)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss bad body tag"))?;
        self.dec_buf = pt.to_vec();
        self.dec_pos = 0;
        Ok(true)
    }
}

impl AsyncRead for SsAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.dec_pos < this.dec_buf.len() {
                let avail = &this.dec_buf[this.dec_pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.dec_pos += take;
                return Poll::Ready(Ok(()));
            }
            if this.try_open_chunk()? {
                continue;
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl SsAeadStream {
    fn poll_drain_enc(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.enc_pos < self.enc_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.enc_buf[self.enc_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.enc_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.enc_buf.clear();
        self.enc_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 先排空上一次尚未写完的密文分帧，绝不丢弃尾部或重复推进 nonce。
        match this.poll_drain_enc(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(SS_MAX_CHUNK);
        this.enc_buf = this.seal_chunk(&buf[..take])?;
        this.enc_pos = 0;
        // 尽量立即写出；即使底层返回 Pending，剩余密文也已安全保存在 enc_buf 中。
        if let Poll::Ready(Err(e)) = this.poll_drain_enc(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_enc(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_enc(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ============================================================================
// TLS ClientConfig 构建（严格 X.509 根证书校验，禁止无校验 verifier）
// ============================================================================

fn make_strict_tls_client_config(
    extra_roots: &[CertificateDer<'static>],
) -> io::Result<Arc<ClientConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid extra root certificate for trojan tls",
            )
        })?;
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

// Loopback unit tests (strict CA verification for Trojan; historical loopback for quarantined SS).
#[cfg(test)]
mod quarantined_protocol_tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn outbound_debug_redacts_all_authentication_fields() {
        let addr = "127.0.0.1:9".parse().unwrap();
        let specs = [
            OutboundSpec::Socks5 { addr, username: Some("sample-user".into()), password: Some("sample-pass".into()) },
            OutboundSpec::HttpConnect { addr, basic_auth: Some("sample-auth".into()) },
            OutboundSpec::Trojan { addr, sni: "test.local".into(), password: "sample-trojan".into(), allow_insecure_tls: false },
            OutboundSpec::ShadowsocksAead { addr, cipher: SsCipher::Aes256Gcm, password: "sample-ss".into() },
            OutboundSpec::Vless { addr, uuid: [99; 16] },
        ];
        for spec in specs {
            let debug = format!("{spec:?}");
            for secret in ["sample-user", "sample-pass", "sample-auth", "sample-trojan", "sample-ss", "[99,"] {
                assert!(!debug.contains(secret), "unexpected credential in Debug");
            }
            assert!(debug.contains("[redacted]"));
        }
    }

    #[tokio::test]
    async fn http_connect_exact_status_and_redacted_rejection() {
        use io::ErrorKind::{ConnectionRefused, InvalidData};
        for (response, expected) in [
            ("HTTP/1.0 200 OK\r\n\r\n", None),
            ("HTTP/1.1 200 Connection established\r\n\r\n", None),
            ("HTTP/1.1 200 \r\n\r\n", None),
            ("HTTP/1.1 407 remote-secret 200\r\n\r\n", Some(ConnectionRefused)),
            ("HTTP/1.1 2000 remote-secret\r\n\r\n", Some(InvalidData)),
            ("HTTP/1.1\t200 remote-secret\r\n\r\n", Some(InvalidData)),
            ("HTTP/1.1  200 remote-secret\r\n\r\n", Some(InvalidData)),
            ("HTTP/1.1 200\r\n\r\n", Some(InvalidData)),
            ("HTTP/1.1 200 bad\0reason\r\n\r\n", Some(InvalidData)),
            ("HTTP/1.1 200 bare\nnewline\r\n\r\n", Some(InvalidData)),
            ("NOTHTTP 200 remote-secret\r\n\r\n", Some(InvalidData)),
        ] {
            let (mut client, mut peer) = tokio::io::duplex(4096);
            let server = async {
                let mut req = Vec::new();
                let mut byte = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    peer.read_exact(&mut byte).await.unwrap();
                    req.push(byte[0]);
                }
                peer.write_all(response.as_bytes()).await.unwrap();
            };
            let target = TargetAddr::new("test.local", 443);
            let (result, ()) = tokio::join!(http_connect_handshake(&mut client, &target, None), server);
            assert_eq!(result.as_ref().err().map(io::Error::kind), expected);
            if let Err(e) = result {
                assert!(!e.to_string().contains("remote-secret"));
                assert!(matches!(e.to_string().as_str(), "http connect rejected" | "invalid HTTP CONNECT response"));
            }
        }
    }

    #[tokio::test]
    async fn http_connect_header_bound_eof_and_payload_preservation() {
        use io::ErrorKind::{InvalidData, UnexpectedEof};
        let prefix = b"HTTP/1.1 200 OK\r\nX-Fill: ";
        let target = TargetAddr::new("test.local", 443);
        let basic = "dXNlcjpwYXNz"; // synthetic Base64 of user:pass
        let spec = OutboundSpec::HttpConnect { addr: "127.0.0.1:9".parse().unwrap(), basic_auth: Some(basic.into()) };
        assert!(validate_hop(&spec, &target).is_ok());
        for (size, terminated, expected) in [
            (4096usize, true, None),
            (4097usize, true, Some(InvalidData)),
            (4096usize, false, Some(InvalidData)),
            (128usize, false, Some(UnexpectedEof)),
        ] {
            let mut response = prefix.to_vec();
            response.resize(size - if terminated { 4 } else { 0 }, b'A');
            if terminated { response.extend_from_slice(b"\r\n\r\n"); }
            assert_eq!(response.len(), size);
            if expected.is_none() { response.extend_from_slice(b"payload"); }
            let (mut client, mut peer) = tokio::io::duplex(8192);
            let server = async {
                let mut req = Vec::new();
                let mut byte = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    peer.read_exact(&mut byte).await.unwrap();
                    req.push(byte[0]);
                }
                assert!(req.windows(b"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n".len())
                    .any(|line| line == b"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                peer.write_all(&response).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(http_connect_handshake(&mut client, &target, Some(basic)), server);
            assert_eq!(result.as_ref().err().map(io::Error::kind), expected);
            if result.is_ok() {
                let mut payload = [0u8; 7];
                client.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"payload");
            }
        }
    }

    #[tokio::test]
    async fn malformed_later_non_trojan_hop_never_connects_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first = OutboundSpec::Socks5 { addr, username: None, password: None };
        let target = TargetAddr::new("test.local", 443);
        let bad = [
            OutboundSpec::HttpConnect { addr, basic_auth: Some("bad\r\nheader".into()) },
            OutboundSpec::Socks5 { addr, username: Some("x".repeat(256)), password: None },
            OutboundSpec::Vless { addr: SocketAddr::new(addr.ip(), 0), uuid: [0; 16] },
        ];
        for hop in bad {
            let error = dial_outbound_chain(&[first.clone(), hop], &target)
                .await.err().expect("invalid later hop must fail");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let error = dial_outbound_chain(&[first.clone(), OutboundSpec::HttpConnect { addr, basic_auth: None }],
            &TargetAddr::new("bad\r\nhost", 443))
            .await.err().expect("invalid final target must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(tokio::time::timeout(Duration::from_millis(80), listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn trojan_chain_shared_deadline_bounds_non_trojan_first_hop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = async {
            let (mut s, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await.unwrap().unwrap();
            let mut greet = [0u8; 3];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut greet)).await.unwrap().unwrap();
            assert_eq!(greet, [5, 1, 0]);
            // A SOCKS server that never sends its response must be bounded by
            // the same chain deadline, not only the later Trojan handshake.
            let mut buf = [0u8; 1];
            assert_eq!(tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.unwrap().unwrap(), 0);
        };
        let specs = [
            OutboundSpec::Socks5 { addr, username: None, password: None },
            OutboundSpec::Trojan { addr, sni: "test.local".into(), password: "sample-pass".into(), allow_insecure_tls: false },
        ];
        let target = TargetAddr::new("test.local", 443);
        let (result, ()) = tokio::join!(
            dial_outbound_chain_with_roots(&specs, &target, &[], Duration::from_millis(200)),
            server
        );
        let error = result.err().expect("chain must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "outbound chain timed out");
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn spawn_socks5_relay() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greet = [0u8; 2];
                    if s.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; greet[1] as usize];
                    if s.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if s.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).await.is_err() || hdr[3] != 0x01 {
                        return;
                    }
                    let mut ip_port = [0u8; 6];
                    if s.read_exact(&mut ip_port).await.is_err() {
                        return;
                    }
                    let dest = SocketAddr::from((
                        [ip_port[0], ip_port[1], ip_port[2], ip_port[3]],
                        u16::from_be_bytes([ip_port[4], ip_port[5]]),
                    ));
                    let Ok(mut up) = TcpStream::connect(dest).await else {
                        return;
                    };
                    if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        addr
    }

    async fn spawn_vless_relay(expected_uuid: [u8; 16]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 19];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if hdr[0] != 0x00 || hdr[1..17] != expected_uuid || hdr[18] != 0x01 {
                        return;
                    }
                    let mut port_atyp = [0u8; 3];
                    if s.read_exact(&mut port_atyp).await.is_err() || port_atyp[2] != 0x01 {
                        return;
                    }
                    let mut ip = [0u8; 4];
                    if s.read_exact(&mut ip).await.is_err() {
                        return;
                    }
                    let dest =
                        SocketAddr::from((ip, u16::from_be_bytes([port_atyp[0], port_atyp[1]])));
                    let Ok(mut up) = TcpStream::connect(dest).await else {
                        return;
                    };
                    if s.write_all(&[0x00, 0x00]).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                });
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn historical_same_implementation_loopback() {
        let echo_addr = spawn_echo_server().await;
        let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());
        // 2. Native Trojan TLS 1.3 loopback with strict RootCertStore verification
        {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cert =
                rcgen::generate_simple_self_signed(vec!["trojan.local".to_string()]).unwrap();
            let cert_der = cert.cert.der().clone();
            let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
            let srv_cfg = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let trojan_addr = listener.local_addr().unwrap();
            let expected_hash = trojan_password_hex("secret-pw");

            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = vec![0u8; 58];
                tls.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..56], expected_hash.as_bytes());
                assert_eq!(&hdr[56..58], b"\r\n");
                let mut cmd_atyp = [0u8; 2];
                tls.read_exact(&mut cmd_atyp).await.unwrap();
                assert_eq!(cmd_atyp, [0x01, 0x01]);
                let mut ip_port_crlf = [0u8; 8];
                tls.read_exact(&mut ip_port_crlf).await.unwrap();
                let mut up = TcpStream::connect(echo_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
            });

            let mut s = dial_trojan_with_roots(
                trojan_addr,
                "trojan.local",
                "secret-pw",
                &target,
                &[cert_der],
                TROJAN_HANDSHAKE_TIMEOUT,
            )
            .await
            .unwrap();
            s.write_all(b"trojan-tls13-ok").await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"trojan-tls13-ok");
        }

        // 3. Native Shadowsocks AEAD (AES-256-GCM & ChaCha20-Poly1305, still quarantined)
        for cipher in [SsCipher::Aes256Gcm, SsCipher::ChaCha20Poly1305] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ss_addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ss = SsAeadStream::accept(tcp, cipher, "ss-pw").await.unwrap();
                // Skip atyp(1) + ipv4(4) + port(2)
                let mut addr_hdr = [0u8; 7];
                ss.read_exact(&mut addr_hdr).await.unwrap();
                assert_eq!(addr_hdr[0], 0x01);
                let mut up = TcpStream::connect(echo_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut ss, &mut up).await;
            });

            let mut s = dial_outbound_unchecked(
                &OutboundSpec::ShadowsocksAead {
                    addr: ss_addr,
                    cipher,
                    password: "ss-pw".to_string(),
                },
                &target,
            )
            .await
            .unwrap();
            s.write_all(b"ss-aead-ok").await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ss-aead-ok");
        }
    }

    // covers: R407 F407-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trojan_multihop_chain_socks5_to_trojan_and_trojan_to_vless() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let echo_addr = spawn_echo_server().await;
        let socks_addr = spawn_socks5_relay().await;
        let vless_uuid = [0x42u8; 16];
        let vless_addr = spawn_vless_relay(vless_uuid).await;

        let cert =
            rcgen::generate_simple_self_signed(vec!["chain.trojan.local".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let srv_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trojan_addr = listener.local_addr().unwrap();
        let expected_hash = trojan_password_hex("chain-pw");

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let expected_hash = expected_hash.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut hdr = [0u8; 58];
                    if tls.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if &hdr[..56] != expected_hash.as_bytes() || &hdr[56..58] != b"\r\n" {
                        return;
                    }
                    let mut cmd_atyp = [0u8; 2];
                    if tls.read_exact(&mut cmd_atyp).await.is_err() || cmd_atyp != [0x01, 0x01] {
                        return;
                    }
                    let mut ip_port_crlf = [0u8; 8];
                    if tls.read_exact(&mut ip_port_crlf).await.is_err() {
                        return;
                    }
                    let dest = SocketAddr::from((
                        [
                            ip_port_crlf[0],
                            ip_port_crlf[1],
                            ip_port_crlf[2],
                            ip_port_crlf[3],
                        ],
                        u16::from_be_bytes([ip_port_crlf[4], ip_port_crlf[5]]),
                    ));
                    let Ok(mut up) = TcpStream::connect(dest).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
                });
            }
        });

        let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());
        let trojan_spec = OutboundSpec::Trojan {
            addr: trojan_addr,
            sni: "chain.trojan.local".to_string(),
            password: "chain-pw".to_string(),
            allow_insecure_tls: false,
        };

        // 1. SOCKS5 -> Trojan -> Echo
        let mut s1 = dial_outbound_chain_with_roots(
            &[
                OutboundSpec::Socks5 {
                    addr: socks_addr,
                    username: None,
                    password: None,
                },
                trojan_spec.clone(),
            ],
            &target,
            std::slice::from_ref(&cert_der),
            TROJAN_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        s1.write_all(b"hop-socks5-trojan").await.unwrap();
        let mut b1 = [0u8; 32];
        let n1 = s1.read(&mut b1).await.unwrap();
        assert_eq!(&b1[..n1], b"hop-socks5-trojan");

        // 2. Trojan -> VLESS -> Echo
        let mut s2 = dial_outbound_chain_with_roots(
            &[
                trojan_spec,
                OutboundSpec::Vless {
                    addr: vless_addr,
                    uuid: vless_uuid,
                },
            ],
            &target,
            &[cert_der],
            TROJAN_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
        s2.write_all(b"hop-trojan-vless").await.unwrap();
        let mut b2 = [0u8; 32];
        let n2 = s2.read(&mut b2).await.unwrap();
        assert_eq!(&b2[..n2], b"hop-trojan-vless");
    }
}
