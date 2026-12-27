//! 原生单进程现代代理出站协议栈（R407 / F407-1）。
//!
//! Experimental only. Legacy proxy remains unchanged; Trojan and Shadowsocks are quarantined.
//! Historical prototype implementations:
//! - `Direct`：直连目标 TCP；
//! - `Socks5`：RFC 1928 + RFC 1929 账号密码鉴权；
//! - `HttpConnect`：HTTP/1.1 `CONNECT` 隧道；
//! - `Trojan`：TLS 1.3 + SHA-224 hex 口令认证隧道；
//! - `ShadowsocksAead`：SIP004/SIP007 AEAD（`aes-256-gcm` / `chacha20-poly1305`）；
//! - `Vless`：VLESS v0 无状态轻量隧道头。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use ring::hkdf::{Prk, Salt, HKDF_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const SS_TAG_LEN: usize = 16;
const SS_SALT_LEN: usize = 32;
const SS_NONCE_LEN: usize = 12;
const SS_MAX_CHUNK: usize = 0x3fff;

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
#[derive(Debug, Clone)]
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
        matches!(self, Self::Trojan { .. } | Self::ShadowsocksAead { .. })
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

/// Experimental native outbound; unvalidated protocols fail before opening a socket.
pub async fn dial_outbound(
    spec: &OutboundSpec,
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    if spec.is_quarantined() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "experimental Trojan/Shadowsocks quarantined pending authentication and interoperability",
        ));
    }
    dial_outbound_unchecked(spec, target).await
}

/// 有序多跳代理链拨号（`hop_0 -> hop_1 -> ... -> target`）。
///
/// 在打开任何套接字前预检全链合法性：拒绝空链、拒绝链内含隔离协议或 `Direct`，绝不静默缩成单跳。
pub async fn dial_outbound_chain(
    specs: &[OutboundSpec],
    target: &TargetAddr,
) -> io::Result<BoxedProxyStream> {
    if specs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty outbound chain",
        ));
    }
    if specs.len() == 1 {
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

    // 第 0 跳连接至第 1 跳代理地址
    let hop1_addr = specs[1].server_addr().expect("validated above");
    let first_target = TargetAddr::new(hop1_addr.ip().to_string(), hop1_addr.port());
    let mut stream = dial_outbound(&specs[0], &first_target).await?;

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

// Internal historical prototype only. Public callers must pass the quarantine above.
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
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let cfg = make_tls_client_config(*allow_insecure_tls)?;
            let server_name = ServerName::try_from(sni.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid trojan sni"))?;
            let mut tls = TlsConnector::from(cfg).connect(server_name, tcp).await?;
            let mut req = Vec::with_capacity(64 + target.host.len());
            req.extend_from_slice(trojan_password_hex(password).as_bytes());
            req.extend_from_slice(b"\r\n");
            req.push(0x01); // CONNECT
            req.extend_from_slice(&target.encode_socks_addr()?);
            req.extend_from_slice(b"\r\n");
            tls.write_all(&req).await?;
            tls.flush().await?;
            Ok(Box::new(tls))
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
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next().unwrap_or("");
    if !first.contains(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("http connect rejected: {first}"),
        ));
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
// TLS ClientConfig 构建（支持自签测试证书显式 opt-in）
// ============================================================================

#[derive(Debug)]
struct AcceptAnyCertVerifier;

impl ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn make_tls_client_config(allow_insecure: bool) -> io::Result<Arc<ClientConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = if allow_insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

// Historical same-implementation loopback evidence only, not protocol conformance.
#[cfg(test)]
mod quarantined_protocol_tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn historical_same_implementation_loopback() {
        let echo_addr = spawn_echo_server().await;
        let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());
        // 2. Native Trojan TLS 1.3 loopback
        {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cert =
                rcgen::generate_simple_self_signed(vec!["trojan.local".to_string()]).unwrap();
            let cert_der = cert.cert.der().clone();
            let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
            let srv_cfg = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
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

            let mut s = dial_outbound_unchecked(
                &OutboundSpec::Trojan {
                    addr: trojan_addr,
                    sni: "trojan.local".to_string(),
                    password: "secret-pw".to_string(),
                    allow_insecure_tls: true,
                },
                &target,
            )
            .await
            .unwrap();
            s.write_all(b"trojan-tls13-ok").await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"trojan-tls13-ok");
        }

        // 3. Native Shadowsocks AEAD (AES-256-GCM & ChaCha20-Poly1305)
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

    /// 外部互操作（需真实节点，默认 `#[ignore]`，不进 CI）：用隔离中的 Trojan 原型对一个真实服务端做
    /// HTTP 往返。节点参数只经环境变量 `NEXUS_TROJAN_NODE`（`ip|port|sni|password|insecure`）传入，
    /// 输出只含状态分类，不打印节点地址或口令。covers: R413
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "external-interop: needs NEXUS_TROJAN_NODE"]
    async fn external_trojan_node_http_roundtrip() {
        let Ok(spec) = std::env::var("NEXUS_TROJAN_NODE") else {
            println!("INTEROP_RESULT=NOT_RUN");
            return;
        };
        let f: Vec<&str> = spec.splitn(5, '|').collect();
        assert_eq!(f.len(), 5, "bad NEXUS_TROJAN_NODE");
        let addr: SocketAddr = format!("{}:{}", f[0], f[1]).parse().unwrap();
        let target = TargetAddr::new("example.com", 80);
        let spec = OutboundSpec::Trojan {
            addr,
            sni: f[2].to_string(),
            password: f[3].to_string(),
            allow_insecure_tls: f[4] == "1",
        };
        let res = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let mut s = dial_outbound_unchecked(&spec, &target).await?;
            s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                .await?;
            let mut buf = vec![0u8; 64];
            let mut n = 0;
            while n < 12 {
                let k = s.read(&mut buf[n..]).await?;
                if k == 0 {
                    break;
                }
                n += k;
            }
            Ok::<_, io::Error>(buf[..n].starts_with(b"HTTP/1."))
        })
        .await;
        match res {
            Ok(Ok(true)) => println!("INTEROP_RESULT=PASS"),
            Ok(Ok(false)) => println!("INTEROP_RESULT=BAD_REPLY"),
            Ok(Err(e)) => println!("INTEROP_RESULT=FAIL:{:?}", e.kind()),
            Err(_) => println!("INTEROP_RESULT=FAIL:Timeout"),
        }
    }
}
