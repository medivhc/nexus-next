//! Trojan TCP (`cmd = 0x01`) 与 UDP Associate (`cmd = 0x03`) 出站实现（R407 / F407-1）。
//!
//! 强制严格 X.509 根证书与 SNI 校验（`allow_insecure_tls = true` 永远在开套接字前 fail-closed 拒绝），
//! 错误文案与 `Debug` 绝不泄露口令或 SHA-224 摘要。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::ClientConfig;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use super::{
    make_strict_tls_client_config, validate_target, BoxedProxyStream, BoxedProxyUdpSocket,
    ProxyUdpSocket, TargetAddr, UdpRecvFuture, UdpSendFuture, MAX_UDP_DATAGRAM_BYTES,
};

/// Trojan TCP 连接 + TLS 握手 + 请求头写出的默认总超时上限（防止慢速/黑洞上游无限挂起）。
pub const TROJAN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub const TROJAN_CMD_CONNECT: u8 = 0x01;
pub const TROJAN_CMD_UDP_ASSOCIATE: u8 = 0x03;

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

/// 在打开任何套接字前校验 Trojan 参数并构造原子请求头，绝不泄露明文口令或摘要。
pub(super) fn validate_trojan_request_with_cmd(
    sni: &str,
    password: &str,
    allow_insecure_tls: bool,
    target: &TargetAddr,
    cmd: u8,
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
    req.push(cmd);
    req.extend_from_slice(&encoded_target);
    req.extend_from_slice(b"\r\n");
    Ok((server_name, req))
}

pub(super) fn validate_trojan_request(
    sni: &str,
    password: &str,
    allow_insecure_tls: bool,
    target: &TargetAddr,
) -> io::Result<(ServerName<'static>, Vec<u8>)> {
    validate_trojan_request_with_cmd(
        sni,
        password,
        allow_insecure_tls,
        target,
        TROJAN_CMD_CONNECT,
    )
}

pub(super) async fn trojan_handshake_on_stream<S>(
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

async fn dial_trojan_raw_with_cmd(
    addr: SocketAddr,
    sni: &str,
    password: &str,
    target: &TargetAddr,
    cmd: u8,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    let (server_name, req) = validate_trojan_request_with_cmd(sni, password, false, target, cmd)?;
    let tls_cfg = make_strict_tls_client_config(extra_roots)?;
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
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

/// 以严格 X.509 证书链与 SNI 校验拨号 Trojan TCP 出站（支持附加受信任私有 CA 根证书与显式超时）。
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
    dial_trojan_raw_with_cmd(
        addr,
        sni,
        password,
        target,
        TROJAN_CMD_CONNECT,
        extra_roots,
        timeout,
    )
    .await
}

/// 以严格 X.509 证书链与 SNI 校验拨号 Trojan UDP Associate (`cmd = 0x03`) 会话。
pub async fn dial_trojan_udp_with_roots(
    addr: SocketAddr,
    sni: &str,
    password: &str,
    initial_target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyUdpSocket> {
    let stream = dial_trojan_raw_with_cmd(
        addr,
        sni,
        password,
        initial_target,
        TROJAN_CMD_UDP_ASSOCIATE,
        extra_roots,
        timeout,
    )
    .await?;
    Ok(Arc::new(TrojanUdpSocket::new(
        stream,
        MAX_UDP_DATAGRAM_BYTES,
    )))
}

/// Trojan UDP Associate 双向分帧会话（`ATYP | ADDR | PORT | LEN(u16BE) | CRLF | PAYLOAD`）。
pub struct TrojanUdpSocket {
    reader: Mutex<ReadHalf<BoxedProxyStream>>,
    writer: Mutex<WriteHalf<BoxedProxyStream>>,
    max_datagram_bytes: usize,
}

impl TrojanUdpSocket {
    pub fn new(stream: BoxedProxyStream, max_datagram_bytes: usize) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
            max_datagram_bytes: max_datagram_bytes.min(u16::MAX as usize),
        }
    }
}

impl ProxyUdpSocket for TrojanUdpSocket {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr) -> UdpSendFuture<'a> {
        Box::pin(async move {
            if payload.len() > self.max_datagram_bytes || payload.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "trojan udp payload exceeds max datagram limit",
                ));
            }
            validate_target(target, false)?;
            let addr_bytes = target.encode_socks_addr()?;
            let mut frame = Vec::with_capacity(addr_bytes.len() + 4 + payload.len());
            frame.extend_from_slice(&addr_bytes);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(payload);

            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> UdpRecvFuture<'a> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            let mut atyp = [0u8; 1];
            r.read_exact(&mut atyp).await?;
            let host = match atyp[0] {
                0x01 => {
                    let mut ip = [0u8; 4];
                    r.read_exact(&mut ip).await?;
                    Ipv4Addr::from(ip).to_string()
                }
                0x04 => {
                    let mut ip = [0u8; 16];
                    r.read_exact(&mut ip).await?;
                    Ipv6Addr::from(ip).to_string()
                }
                0x03 => {
                    let mut dlen = [0u8; 1];
                    r.read_exact(&mut dlen).await?;
                    if dlen[0] == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "empty domain in trojan udp frame",
                        ));
                    }
                    let mut domain = vec![0u8; dlen[0] as usize];
                    r.read_exact(&mut domain).await?;
                    String::from_utf8(domain).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid utf8 domain in trojan udp frame",
                        )
                    })?
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid trojan udp atyp",
                    ));
                }
            };
            let mut tail_hdr = [0u8; 6]; // port(2) + len(2) + crlf(2)
            r.read_exact(&mut tail_hdr).await?;
            let port = u16::from_be_bytes([tail_hdr[0], tail_hdr[1]]);
            let payload_len = u16::from_be_bytes([tail_hdr[2], tail_hdr[3]]) as usize;
            if &tail_hdr[4..6] != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid trojan udp crlf",
                ));
            }
            if payload_len > self.max_datagram_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trojan udp frame exceeds max datagram limit",
                ));
            }
            let target = TargetAddr::new(host, port);
            validate_target(&target, false).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid target in trojan udp frame",
                )
            })?;
            let mut payload = vec![0u8; payload_len];
            r.read_exact(&mut payload).await?;
            Ok((payload, target))
        })
    }
}
