//! VLESS v0 出站实现：严格 TLS (`VlessTls`) 与 XTLS REALITY (`VlessReality`) + TCP (`0x01`) / UDP (`0x02`)（R407 / F407-1）。
//!
//! 安全边界：
//! - 裸明文 `OutboundSpec::Vless` 已被隔离 fail-closed（在 `outbound/mod.rs` 打开任何套接字前拒绝）；
//! - `VlessTls` 强制严格 X.509/SNI 校验（`allow_insecure_tls = true` fail-closed 拒绝）；
//! - `VlessReality` 内置纯 safe Rust RFC 8446 TLS 1.3 X25519 + HKDF-SHA256 + AES-128-GCM SessionID +
//!   HMAC-SHA512 临时 Ed25519 证书认证（防诱饵站点降级，认证失败前发送 0 字节 VLESS UUID）；
//! - `VlessStream<S>` 采用**惰性响应头剥离**（首次 `poll_read` 时剥离 `[0x00, addon_len, addons...]`），
//!   100% 兼容真实 Xray-core / sing-box 服务端延迟回写响应头行为。

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::digest::{self, Context as DigestContext};
use ring::hkdf::{self, KeyType, Prk, Salt, HKDF_SHA256, HKDF_SHA384};
use ring::hmac;
use ring::signature::{UnparsedPublicKey, ED25519};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::quic_transport::ct_eq;

use super::{
    make_strict_tls_client_config, validate_target, BoxedProxyStream, BoxedProxyUdpSocket,
    ProxyUdpSocket, TargetAddr, UdpRecvFuture, UdpSendFuture, MAX_UDP_DATAGRAM_BYTES,
};

pub const VLESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;

const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_RECORD_ALERT: u8 = 0x15;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;
const TLS_MAX_PLAINTEXT: usize = 16384;
const TLS_MAX_CIPHERTEXT: usize = TLS_MAX_PLAINTEXT + 256;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// ============================================================================
// VLESS v0 Request Encoding & Lazy Response Stripping Stream
// ============================================================================

pub fn encode_vless_request_header(
    uuid: &[u8; 16],
    cmd: u8,
    target: &TargetAddr,
) -> io::Result<Vec<u8>> {
    validate_target(target, false)?;
    let addr = target.encode_vless_addr()?;
    let mut hdr = Vec::with_capacity(19 + addr.len());
    hdr.push(0x00); // VLESS v0
    hdr.extend_from_slice(uuid);
    hdr.push(0x00); // addons length = 0
    hdr.push(cmd);
    hdr.extend_from_slice(&addr);
    Ok(hdr)
}

enum VlessRespHeaderState {
    NeedPrefix,
    NeedAddons(usize),
    Done,
}

/// 惰性剥离 VLESS 响应头（`[version=0x00, addon_len, addons...]`）的双向代理流。
pub struct VlessStream<S> {
    inner: S,
    resp_state: VlessRespHeaderState,
    hdr_buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> VlessStream<S> {
    pub async fn connect_on_stream(
        mut inner: S,
        uuid: &[u8; 16],
        target: &TargetAddr,
    ) -> io::Result<Self> {
        let hdr = encode_vless_request_header(uuid, VLESS_CMD_TCP, target)?;
        inner.write_all(&hdr).await?;
        inner.flush().await?;
        Ok(Self {
            inner,
            resp_state: VlessRespHeaderState::NeedPrefix,
            hdr_buf: Vec::with_capacity(2),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.resp_state {
                VlessRespHeaderState::Done => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                VlessRespHeaderState::NeedPrefix => {
                    let want = 2 - this.hdr_buf.len();
                    let mut tmp = [0u8; 2];
                    let mut rbuf = ReadBuf::new(&mut tmp[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let filled = rbuf.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof before vless response header",
                                )));
                            }
                            this.hdr_buf.extend_from_slice(filled);
                            if this.hdr_buf.len() == 2 {
                                if this.hdr_buf[0] != 0x00 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid vless response version",
                                    )));
                                }
                                let addon_len = this.hdr_buf[1] as usize;
                                this.hdr_buf.clear();
                                if addon_len == 0 {
                                    this.resp_state = VlessRespHeaderState::Done;
                                } else {
                                    this.resp_state = VlessRespHeaderState::NeedAddons(addon_len);
                                }
                            }
                        }
                    }
                }
                VlessRespHeaderState::NeedAddons(rem) => {
                    let mut tmp = [0u8; 256];
                    let take = rem.min(tmp.len());
                    let mut rbuf = ReadBuf::new(&mut tmp[..take]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof while reading vless response addons",
                                )));
                            }
                            if n >= rem {
                                this.resp_state = VlessRespHeaderState::Done;
                            } else {
                                this.resp_state = VlessRespHeaderState::NeedAddons(rem - n);
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ============================================================================
// VLESS UDP (`cmd = 0x02`, `u16 BE len || payload`)
// ============================================================================

struct VlessUdpReaderState {
    reader: ReadHalf<BoxedProxyStream>,
    resp_stripped: bool,
}

pub struct VlessUdpSocket {
    bound_target: TargetAddr,
    reader: Mutex<VlessUdpReaderState>,
    writer: Mutex<WriteHalf<BoxedProxyStream>>,
}

impl VlessUdpSocket {
    pub fn new(stream: BoxedProxyStream, bound_target: TargetAddr) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            bound_target,
            reader: Mutex::new(VlessUdpReaderState {
                reader: r,
                resp_stripped: false,
            }),
            writer: Mutex::new(w),
        }
    }
}

impl ProxyUdpSocket for VlessUdpSocket {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr) -> UdpSendFuture<'a> {
        Box::pin(async move {
            if target != &self.bound_target {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless udp stream is bound to a single target",
                ));
            }
            if payload.len() > MAX_UDP_DATAGRAM_BYTES || payload.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless udp payload exceeds limit",
                ));
            }
            let mut frame = Vec::with_capacity(2 + payload.len());
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(payload);
            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> UdpRecvFuture<'a> {
        Box::pin(async move {
            let mut st = self.reader.lock().await;
            if !st.resp_stripped {
                let mut hdr = [0u8; 2];
                st.reader.read_exact(&mut hdr).await?;
                if hdr[0] != 0x00 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid vless udp response version",
                    ));
                }
                if hdr[1] > 0 {
                    let mut skip = vec![0u8; hdr[1] as usize];
                    st.reader.read_exact(&mut skip).await?;
                }
                st.resp_stripped = true;
            }
            let mut len_b = [0u8; 2];
            st.reader.read_exact(&mut len_b).await?;
            let plen = u16::from_be_bytes(len_b) as usize;
            if plen > MAX_UDP_DATAGRAM_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vless udp packet exceeds max datagram limit",
                ));
            }
            let mut payload = vec![0u8; plen];
            st.reader.read_exact(&mut payload).await?;
            Ok((payload, self.bound_target.clone()))
        })
    }
}

// ============================================================================
// VLESS-TLS (`tokio-rustls` strict verification)
// ============================================================================

pub(super) fn validate_vless_tls_params(
    sni: &str,
    allow_insecure_tls: bool,
    target: &TargetAddr,
) -> io::Result<ServerName<'static>> {
    if allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vless-tls with allow_insecure_tls=true is rejected fail-closed",
        ));
    }
    if sni.is_empty() || sni != sni.trim() || sni.bytes().any(|b| b.is_ascii_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid vless-tls sni",
        ));
    }
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vless-tls sni"))?;
    validate_target(target, false)?;
    target.encode_vless_addr()?;
    Ok(server_name)
}

pub async fn dial_vless_tls_on_stream<S>(
    stream: S,
    uuid: &[u8; 16],
    sni: &str,
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_name = validate_vless_tls_params(sni, false, target)?;
    let tls_cfg = make_strict_tls_client_config(extra_roots)?;
    let vless = tokio::time::timeout(timeout, async move {
        let tls = TlsConnector::from(tls_cfg)
            .connect(server_name, stream)
            .await
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("vless-tls handshake failed: {}", e.kind()),
                )
            })?;
        VlessStream::connect_on_stream(tls, uuid, target).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless-tls handshake timed out"))??;
    Ok(Box::new(vless))
}

pub async fn dial_vless_tls_with_roots(
    addr: SocketAddr,
    uuid: &[u8; 16],
    sni: &str,
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    let _ = validate_vless_tls_params(sni, false, target)?;
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid vless-tls timeout"))?;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless-tls connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "vless-tls handshake timed out",
        ));
    }
    dial_vless_tls_on_stream(tcp, uuid, sni, target, extra_roots, remain).await
}

pub async fn dial_vless_tls_udp_with_roots(
    addr: SocketAddr,
    uuid: &[u8; 16],
    sni: &str,
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyUdpSocket> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    let server_name = validate_vless_tls_params(sni, false, target)?;
    let tls_cfg = make_strict_tls_client_config(extra_roots)?;
    let hdr = encode_vless_request_header(uuid, VLESS_CMD_UDP, target)?;
    let stream: BoxedProxyStream = tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls = TlsConnector::from(tls_cfg)
            .connect(server_name, tcp)
            .await
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("vless-tls udp handshake failed: {}", e.kind()),
                )
            })?;
        tls.write_all(&hdr).await?;
        tls.flush().await?;
        Ok::<BoxedProxyStream, io::Error>(Box::new(tls))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless-tls udp handshake timed out"))??;
    Ok(Arc::new(VlessUdpSocket::new(stream, target.clone())))
}

// ============================================================================
// VLESS-Reality (Self-contained Safe Rust RFC 8446 TLS 1.3 X25519 Client)
// ============================================================================

#[derive(Clone, Copy)]
struct FixedLen(usize);

impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tls13CipherSuite {
    Aes128GcmSha256,        // 0x1301
    Aes256GcmSha384,        // 0x1302
    ChaCha20Poly1305Sha256, // 0x1303
}

impl Tls13CipherSuite {
    fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &digest::SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &digest::SHA256,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }
}

fn hkdf_expand_label(
    prk: &Prk,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let info_slice = [info.as_slice()];
    let okm = prk
        .expand(&info_slice, FixedLen(out_len))
        .map_err(|_| io::Error::other("tls13 hkdf expand failed"))?;
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("tls13 hkdf fill failed"))?;
    Ok(out)
}

fn derive_secret(
    suite: Tls13CipherSuite,
    prk: &Prk,
    label: &[u8],
    transcript_hash: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    hkdf_expand_label(prk, label, transcript_hash, suite.hash_len())
}

struct TrafficCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_secret(suite: Tls13CipherSuite, secret: &[u8]) -> io::Result<Self> {
        let prk = Prk::new_less_safe(suite.hkdf_alg(), secret);
        let key_bytes = hkdf_expand_label(&prk, b"key", &[], suite.key_len())?;
        let iv_bytes = hkdf_expand_label(&prk, b"iv", &[], 12)?;
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes)
            .map_err(|_| io::Error::other("tls13 key init failed"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.seq == u64::MAX {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls13 record sequence exhausted",
            ));
        }
        let seq = self.seq;
        self.seq += 1;
        let mut nonce = self.iv;
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn seal_record(&mut self, inner_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let ct_len = plaintext.len() + 1 + 16;
        let hdr = [
            TLS_RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xFF) as u8,
            (ct_len & 0xFF) as u8,
        ];
        let mut body = Vec::with_capacity(ct_len);
        body.extend_from_slice(plaintext);
        body.push(inner_type);
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&hdr), &mut body)
            .map_err(|_| io::Error::other("tls13 record seal failed"))?;
        body.extend_from_slice(tag.as_ref());
        let mut out = Vec::with_capacity(5 + body.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn open_record(&mut self, hdr: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if ciphertext.len() < 17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls13 ciphertext too short",
            ));
        }
        let mut buf = ciphertext.to_vec();
        let nonce = self.next_nonce()?;
        let pt = self
            .key
            .open_in_place(nonce, Aad::from(hdr), &mut buf)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "tls13 record decrypt failed")
            })?;
        let mut end = pt.len();
        while end > 0 && pt[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls13 missing inner content type",
            ));
        }
        let inner_type = pt[end - 1];
        Ok((inner_type, pt[..end - 1].to_vec()))
    }
}

pub(super) fn validate_reality_params(
    server_name: &str,
    reality_public_key: &[u8; 32],
    short_id: &[u8],
    target: &TargetAddr,
) -> io::Result<()> {
    if server_name.is_empty()
        || server_name != server_name.trim()
        || server_name.bytes().any(|b| b.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid reality server_name",
        ));
    }
    let _ = ServerName::try_from(server_name.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid reality server_name"))?;
    if reality_public_key.iter().all(|&b| b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reality public key must not be all-zero",
        ));
    }
    if short_id.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reality short_id must be at most 8 bytes",
        ));
    }
    validate_target(target, false)?;
    target.encode_vless_addr()?;
    Ok(())
}

fn build_reality_client_hello(
    server_name: &str,
    client_random: &[u8; 32],
    client_eph_pub: &[u8; 32],
    auth_key: &[u8; 16],
    short_id: &[u8],
) -> io::Result<(Vec<u8>, [u8; 32])> {
    let mut exts = Vec::with_capacity(128 + server_name.len());

    // 1. SNI (0x0000)
    let sni_bytes = server_name.as_bytes();
    let sni_list_len = 3 + sni_bytes.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_list_len + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_versions (0x002b): TLS 1.3 only
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000a): X25519
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);

    // 4. signature_algorithms (0x000d): Ed25519, ECDSA-P256-SHA256, RSA-PSS-SHA256
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x08, 0x07, 0x04, 0x03, 0x08, 0x04,
    ]);

    // 5. key_share (0x0033): X25519
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(client_eph_pub);

    // ClientHello body with 32-byte zero session_id placeholder
    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + 2 + 6 + 2 + 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random);
    body.push(32); // session_id len
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // legacy compression methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut ch = Vec::with_capacity(4 + body.len());
    ch.push(0x01); // ClientHello
    let blen = body.len();
    ch.push(((blen >> 16) & 0xFF) as u8);
    ch.push(((blen >> 8) & 0xFF) as u8);
    ch.push((blen & 0xFF) as u8);
    ch.extend_from_slice(&body);

    // Encrypt 16-byte REALITY SessionID using AES-128-GCM with AAD = zeroed ClientHello handshake message
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut sid_pt = [0u8; 16];
    sid_pt[0] = 1;
    sid_pt[1] = 8;
    sid_pt[2] = 4;
    sid_pt[3] = 0;
    sid_pt[4..8].copy_from_slice(&now_secs.to_be_bytes());
    sid_pt[8..8 + short_id.len()].copy_from_slice(short_id);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);
    let unbound = UnboundKey::new(&AES_128_GCM, auth_key)
        .map_err(|_| io::Error::other("reality auth key init failed"))?;
    let aead = LessSafeKey::new(unbound);
    let mut sid_ct = sid_pt.to_vec();
    let tag = aead
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(ch.as_slice()),
            &mut sid_ct,
        )
        .map_err(|_| io::Error::other("reality session id seal failed"))?;
    let mut encrypted_sid = [0u8; 32];
    encrypted_sid[..16].copy_from_slice(&sid_ct);
    encrypted_sid[16..32].copy_from_slice(tag.as_ref());

    // Splice encrypted 32-byte SessionID into ClientHello at offset 4 + 2 + 32 + 1 = 39
    ch[39..71].copy_from_slice(&encrypted_sid);
    Ok((ch, encrypted_sid))
}

async fn read_tls_record<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > TLS_MAX_CIPHERTEXT + 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls13 record exceeds max length",
        ));
    }
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await?;
    Ok((hdr, payload))
}

struct ParsedServerHello {
    suite: Tls13CipherSuite,
    server_eph_pub: [u8; 32],
}

fn parse_server_hello(hs_msg: &[u8], expected_sid: &[u8; 32]) -> io::Result<ParsedServerHello> {
    if hs_msg.len() < 4 + 2 + 32 + 1 || hs_msg[0] != 0x02 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected tls13 ServerHello",
        ));
    }
    let msg_len = ((hs_msg[1] as usize) << 16) | ((hs_msg[2] as usize) << 8) | (hs_msg[3] as usize);
    if 4 + msg_len != hs_msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ServerHello length",
        ));
    }
    let body = &hs_msg[4..];
    if body.len() < 35 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ServerHello",
        ));
    }
    if body[2..34] == HRR_RANDOM {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tls13 HelloRetryRequest unsupported for reality",
        ));
    }
    let sid_len = body[34] as usize;
    if sid_len != 32 || body.len() < 35 + 32 + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ServerHello session id",
        ));
    }
    if !ct_eq(&body[35..67], expected_sid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ServerHello session id mismatch",
        ));
    }
    let suite_code = u16::from_be_bytes([body[67], body[68]]);
    let suite = Tls13CipherSuite::from_u16(suite_code).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unsupported tls13 cipher suite")
    })?;
    if body[69] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ServerHello compression method",
        ));
    }
    if body.len() < 72 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing extensions",
        ));
    }
    let ext_len = u16::from_be_bytes([body[70], body[71]]) as usize;
    if body.len() != 72 + ext_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello extensions length mismatch",
        ));
    }
    let mut off = 72usize;
    let mut is_tls13 = false;
    let mut server_pub: Option<[u8; 32]> = None;
    while off + 4 <= body.len() {
        let etype = u16::from_be_bytes([body[off], body[off + 1]]);
        let elen = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + elen > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ServerHello extension",
            ));
        }
        let edata = &body[off..off + elen];
        match etype {
            0x002b if edata == [0x03, 0x04] => is_tls13 = true,
            0x0033 if edata.len() == 36 && edata[0..4] == [0x00, 0x1d, 0x00, 0x20] => {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&edata[4..36]);
                server_pub = Some(pk);
            }
            _ => {}
        }
        off += elen;
    }
    if !is_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reality server did not negotiate TLS 1.3",
        ));
    }
    let server_eph_pub = server_pub.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing X25519 key_share",
        )
    })?;
    Ok(ParsedServerHello {
        suite,
        server_eph_pub,
    })
}

/// 极简严格 ASN.1 DER 读取器：从 X.509 证书中提取 Ed25519 公钥（32B）与顶层证书签名（64B）。
fn read_der_tlv(input: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    let tag = *input
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated der tag"))?;
    let l0 = *input
        .get(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated der len"))?;
    let (len, hdr_len) = if (l0 & 0x80) == 0 {
        (l0 as usize, 2usize)
    } else {
        let count = (l0 & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid der length encoding",
            ));
        }
        let mut v = 0usize;
        for i in 0..count {
            v = (v << 8) | (input[2 + i] as usize);
        }
        (v, 2 + count)
    };
    if input.len() < hdr_len + len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated der value",
        ));
    }
    Ok((tag, &input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

fn extract_ed25519_pub_and_sig_from_x509(cert_der: &[u8]) -> io::Result<([u8; 32], [u8; 64])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_seq, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "x509 not a SEQUENCE",
        ));
    }
    let (tbs_tag, tbs_val, rem1) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "x509 tbsCertificate not a SEQUENCE",
        ));
    }
    let (_sig_alg_tag, _sig_alg_val, rem2) = read_der_tlv(rem1)?;
    let (sig_tag, sig_val, _) = read_der_tlv(rem2)?;
    if sig_tag != 0x03 || sig_val.len() != 65 || sig_val[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "x509 signatureValue is not a 64-byte REALITY HMAC",
        ));
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_val[1..65]);

    // Walk tbsCertificate fields to find SubjectPublicKeyInfo (SEQUENCE containing Ed25519 OID 1.3.101.112)
    let mut cur = tbs_val;
    let mut found_pub: Option<[u8; 32]> = None;
    while !cur.is_empty() {
        let (ftag, fval, next) = read_der_tlv(cur)?;
        cur = next;
        if ftag == 0x30 {
            // Check if this SEQUENCE is SubjectPublicKeyInfo { AlgorithmIdentifier { OID 1.3.101.112 }, BIT STRING (32B) }
            if let Ok((alg_tag, alg_val, spki_rem)) = read_der_tlv(fval) {
                if alg_tag == 0x30 {
                    if let Ok((oid_tag, oid_val, _)) = read_der_tlv(alg_val) {
                        if oid_tag == 0x06 && oid_val == [0x2B, 0x65, 0x70] {
                            let (pk_tag, pk_val, _) = read_der_tlv(spki_rem)?;
                            if pk_tag == 0x03 && pk_val.len() == 33 && pk_val[0] == 0x00 {
                                let mut pk = [0u8; 32];
                                pk.copy_from_slice(&pk_val[1..33]);
                                found_pub = Some(pk);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    let ed25519_pub = found_pub.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "x509 missing Ed25519 public key for REALITY verification",
        )
    })?;
    Ok((ed25519_pub, cert_sig))
}

fn parse_first_cert_from_tls13_certificate_msg(body: &[u8]) -> io::Result<&[u8]> {
    if body.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty Certificate message",
        ));
    }
    let ctx_len = body[0] as usize;
    let list_off = 1 + ctx_len;
    if body.len() < list_off + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated Certificate list header",
        ));
    }
    let list_len = ((body[list_off] as usize) << 16)
        | ((body[list_off + 1] as usize) << 8)
        | (body[list_off + 2] as usize);
    let entry_off = list_off + 3;
    if list_len < 5 || body.len() < entry_off + list_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Certificate list length",
        ));
    }
    let cert_len = ((body[entry_off] as usize) << 16)
        | ((body[entry_off + 1] as usize) << 8)
        | (body[entry_off + 2] as usize);
    let cert_start = entry_off + 3;
    if body.len() < cert_start + cert_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated Certificate entry",
        ));
    }
    Ok(&body[cert_start..cert_start + cert_len])
}

/// 完成 REALITY 认证与 TLS 1.3 密钥派生后的应用数据加密流（实现 `AsyncRead + AsyncWrite`）。
pub struct RealityTlsStream<S> {
    inner: S,
    enc: TrafficCipher,
    dec: TrafficCipher,
    enc_buf: Vec<u8>,
    enc_pos: usize,
    raw_in: Vec<u8>,
    dec_buf: Vec<u8>,
    dec_pos: usize,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> RealityTlsStream<S> {
    pub async fn connect_on_stream(
        mut inner: S,
        server_name: &str,
        reality_public_key: &[u8; 32],
        short_id: &[u8],
    ) -> io::Result<Self> {
        let mut client_eph_priv = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *client_eph_priv)
            .map_err(|_| io::Error::other("reality rng failed"))?;
        let client_eph_pub = X25519_BASEPOINT.mul_clamped(*client_eph_priv).to_bytes();

        let reality_shared = Zeroizing::new(
            MontgomeryPoint(*reality_public_key)
                .mul_clamped(*client_eph_priv)
                .to_bytes(),
        );
        if reality_shared.iter().all(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reality x25519 low-order public key rejected",
            ));
        }

        let mut client_random = [0u8; 32];
        getrandom::fill(&mut client_random).map_err(|_| io::Error::other("reality rng failed"))?;

        let prk_auth = Salt::new(HKDF_SHA256, &client_random[..20]).extract(&*reality_shared);
        let okm_auth = prk_auth
            .expand(&[b"REALITY"], FixedLen(16))
            .map_err(|_| io::Error::other("reality hkdf expand failed"))?;
        let mut auth_key = Zeroizing::new([0u8; 16]);
        okm_auth
            .fill(&mut *auth_key)
            .map_err(|_| io::Error::other("reality hkdf fill failed"))?;

        let (ch_msg, encrypted_sid) = build_reality_client_hello(
            server_name,
            &client_random,
            &client_eph_pub,
            &auth_key,
            short_id,
        )?;

        // Send ClientHello record
        let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
        ch_rec.extend_from_slice(&[
            TLS_RECORD_HANDSHAKE,
            0x03,
            0x01,
            ((ch_msg.len() >> 8) & 0xFF) as u8,
            (ch_msg.len() & 0xFF) as u8,
        ]);
        ch_rec.extend_from_slice(&ch_msg);
        inner.write_all(&ch_rec).await?;
        inner.flush().await?;

        // Read ServerHello record
        let (sh_hdr, sh_rec) = read_tls_record(&mut inner).await?;
        if sh_hdr[0] != TLS_RECORD_HANDSHAKE {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reality server did not send Handshake ServerHello",
            ));
        }
        let parsed_sh = parse_server_hello(&sh_rec, &encrypted_sid)?;
        let suite = parsed_sh.suite;

        // Transcript starts with ClientHello || ServerHello
        let mut transcript = DigestContext::new(suite.digest_alg());
        transcript.update(&ch_msg);
        transcript.update(&sh_rec);
        let sh_hash = transcript.clone().finish();

        // Ephemeral TLS 1.3 ECDHE
        let tls_shared = Zeroizing::new(
            MontgomeryPoint(parsed_sh.server_eph_pub)
                .mul_clamped(*client_eph_priv)
                .to_bytes(),
        );
        if tls_shared.iter().all(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reality server sent low-order X25519 key share",
            ));
        }

        // RFC 8446 §7.1 Key Schedule
        let empty_hash = digest::digest(suite.digest_alg(), &[]);
        let zero_key = vec![0u8; suite.hash_len()];
        let early_prk = Salt::new(suite.hkdf_alg(), &zero_key).extract(&zero_key);
        let derived_early = derive_secret(suite, &early_prk, b"derived", empty_hash.as_ref())?;
        let hs_prk = Salt::new(suite.hkdf_alg(), &derived_early).extract(&*tls_shared);
        let c_hs_secret = derive_secret(suite, &hs_prk, b"c hs traffic", sh_hash.as_ref())?;
        let s_hs_secret = derive_secret(suite, &hs_prk, b"s hs traffic", sh_hash.as_ref())?;

        let mut c_hs_cipher = TrafficCipher::from_secret(suite, &c_hs_secret)?;
        let mut s_hs_cipher = TrafficCipher::from_secret(suite, &s_hs_secret)?;

        // Read encrypted server handshake messages: EE -> Cert -> CertVerify -> Finished
        let mut hs_buf = Vec::new();
        let mut ccs_seen = false;
        let mut seen_ee = false;
        let mut ed25519_pub: Option<[u8; 32]> = None;
        let mut seen_cv = false;
        let mut seen_fin = false;

        while !seen_fin {
            while hs_buf.len() < 4 {
                let (hdr, payload) = read_tls_record(&mut inner).await?;
                if hdr[0] == TLS_RECORD_CHANGE_CIPHER_SPEC && !ccs_seen {
                    ccs_seen = true;
                    continue;
                }
                if hdr[0] != TLS_RECORD_APPLICATION_DATA {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unexpected record during reality handshake",
                    ));
                }
                let (inner_type, pt) = s_hs_cipher.open_record(&hdr, &payload)?;
                if inner_type != TLS_RECORD_HANDSHAKE {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unexpected inner content type during reality handshake",
                    ));
                }
                hs_buf.extend_from_slice(&pt);
            }
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            while hs_buf.len() < 4 + msg_len {
                let (hdr, payload) = read_tls_record(&mut inner).await?;
                if hdr[0] != TLS_RECORD_APPLICATION_DATA {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unexpected record mid-handshake message",
                    ));
                }
                let (inner_type, pt) = s_hs_cipher.open_record(&hdr, &payload)?;
                if inner_type != TLS_RECORD_HANDSHAKE {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unexpected inner content type mid-handshake",
                    ));
                }
                hs_buf.extend_from_slice(&pt);
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
            let msg_type = msg[0];
            let body = &msg[4..];

            match msg_type {
                0x08 => {
                    // EncryptedExtensions
                    if seen_ee {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "duplicate EncryptedExtensions",
                        ));
                    }
                    seen_ee = true;
                    transcript.update(&msg);
                }
                0x0b => {
                    // Certificate — REALITY HMAC-SHA512 verification!
                    if !seen_ee || ed25519_pub.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected Certificate message order",
                        ));
                    }
                    let cert_der = parse_first_cert_from_tls13_certificate_msg(body)?;
                    let (pub_key, cert_sig) = extract_ed25519_pub_and_sig_from_x509(cert_der)?;
                    let expected_sig =
                        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &*auth_key), &pub_key);
                    if !ct_eq(expected_sig.as_ref(), &cert_sig) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "reality server certificate HMAC authentication failed",
                        ));
                    }
                    ed25519_pub = Some(pub_key);
                    transcript.update(&msg);
                }
                0x0f => {
                    // CertificateVerify (Ed25519)
                    let pub_key = ed25519_pub.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CertificateVerify before Certificate",
                        )
                    })?;
                    if body.len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated CertificateVerify",
                        ));
                    }
                    let scheme = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if scheme != 0x0807 || body.len() != 4 + sig_len {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "reality CertificateVerify must use Ed25519",
                        ));
                    }
                    let th = transcript.clone().finish();
                    let mut signed_content = Vec::with_capacity(64 + 34 + th.as_ref().len());
                    signed_content.extend_from_slice(&[0x20u8; 64]);
                    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    signed_content.extend_from_slice(th.as_ref());
                    UnparsedPublicKey::new(&ED25519, &pub_key)
                        .verify(&signed_content, &body[4..])
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "reality CertificateVerify Ed25519 signature invalid",
                            )
                        })?;
                    seen_cv = true;
                    transcript.update(&msg);
                }
                0x14 => {
                    // Server Finished
                    if !seen_cv {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "server Finished before CertificateVerify",
                        ));
                    }
                    let th = transcript.clone().finish();
                    let s_hs_prk = Prk::new_less_safe(suite.hkdf_alg(), &s_hs_secret);
                    let fin_key = hkdf_expand_label(&s_hs_prk, b"finished", &[], suite.hash_len())?;
                    let expected_verify =
                        hmac::sign(&hmac::Key::new(suite.hmac_alg(), &fin_key), th.as_ref());
                    if !ct_eq(expected_verify.as_ref(), body) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "reality server Finished MAC mismatch",
                        ));
                    }
                    transcript.update(&msg);
                    seen_fin = true;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected handshake message during reality handshake",
                    ));
                }
            }
        }

        // Derive application traffic secrets from transcript through server Finished
        let server_fin_hash = transcript.finish();
        let derived_hs = derive_secret(suite, &hs_prk, b"derived", empty_hash.as_ref())?;
        let master_prk = Salt::new(suite.hkdf_alg(), &derived_hs).extract(&zero_key);
        let c_app_secret = derive_secret(
            suite,
            &master_prk,
            b"c ap traffic",
            server_fin_hash.as_ref(),
        )?;
        let s_app_secret = derive_secret(
            suite,
            &master_prk,
            b"s ap traffic",
            server_fin_hash.as_ref(),
        )?;

        // Build & send client ChangeCipherSpec + encrypted Finished
        let c_hs_prk = Prk::new_less_safe(suite.hkdf_alg(), &c_hs_secret);
        let c_fin_key = hkdf_expand_label(&c_hs_prk, b"finished", &[], suite.hash_len())?;
        let c_verify = hmac::sign(
            &hmac::Key::new(suite.hmac_alg(), &c_fin_key),
            server_fin_hash.as_ref(),
        );
        let mut c_fin_msg = Vec::with_capacity(4 + c_verify.as_ref().len());
        c_fin_msg.push(0x14);
        let flen = c_verify.as_ref().len();
        c_fin_msg.push(((flen >> 16) & 0xFF) as u8);
        c_fin_msg.push(((flen >> 8) & 0xFF) as u8);
        c_fin_msg.push((flen & 0xFF) as u8);
        c_fin_msg.extend_from_slice(c_verify.as_ref());

        let c_fin_rec = c_hs_cipher.seal_record(TLS_RECORD_HANDSHAKE, &c_fin_msg)?;
        let mut wire = Vec::with_capacity(6 + c_fin_rec.len());
        wire.extend_from_slice(&[TLS_RECORD_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
        wire.extend_from_slice(&c_fin_rec);
        inner.write_all(&wire).await?;
        inner.flush().await?;

        let enc = TrafficCipher::from_secret(suite, &c_app_secret)?;
        let dec = TrafficCipher::from_secret(suite, &s_app_secret)?;

        Ok(Self {
            inner,
            enc,
            dec,
            enc_buf: Vec::new(),
            enc_pos: 0,
            raw_in: Vec::new(),
            dec_buf: Vec::new(),
            dec_pos: 0,
            eof: false,
        })
    }

    fn poll_drain_enc(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.enc_pos < self.enc_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.enc_buf[self.enc_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality tls write zero",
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

    fn try_decrypt_record(&mut self) -> io::Result<bool> {
        if self.raw_in.len() < 5 {
            return Ok(false);
        }
        let rec_len = u16::from_be_bytes([self.raw_in[3], self.raw_in[4]]) as usize;
        if rec_len > TLS_MAX_CIPHERTEXT + 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reality tls record exceeds max length",
            ));
        }
        if self.raw_in.len() < 5 + rec_len {
            return Ok(false);
        }
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&self.raw_in[..5]);
        let payload: Vec<u8> = self.raw_in.drain(..5 + rec_len).skip(5).collect();
        if hdr[0] == TLS_RECORD_CHANGE_CIPHER_SPEC {
            return Ok(true);
        }
        if hdr[0] != TLS_RECORD_APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected outer tls record type",
            ));
        }
        let (inner_type, pt) = self.dec.open_record(&hdr, &payload)?;
        match inner_type {
            TLS_RECORD_APPLICATION_DATA => {
                self.dec_buf = pt;
                self.dec_pos = 0;
                Ok(true)
            }
            TLS_RECORD_HANDSHAKE => {
                // Ignore post-handshake NewSessionTicket
                Ok(true)
            }
            TLS_RECORD_ALERT => {
                if pt.len() >= 2 && pt[1] == 0 {
                    // close_notify
                    self.eof = true;
                    Ok(true)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "reality tls fatal alert received",
                    ))
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected inner tls record type",
            )),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for RealityTlsStream<S> {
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
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.try_decrypt_record()? {
                continue;
            }
            // Bounded read: at most what is needed for the current TLS record header/body
            let target_len = if this.raw_in.len() < 5 {
                5
            } else {
                let rec_len = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                if rec_len > TLS_MAX_CIPHERTEXT + 256 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality tls record exceeds max length",
                    )));
                }
                5 + rec_len
            };
            let missing = target_len.saturating_sub(this.raw_in.len()).min(8192);
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp[..missing]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if this.raw_in.is_empty() {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "reality tls truncated record",
                        )));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_enc(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(TLS_MAX_PLAINTEXT);
        this.enc_buf = this
            .enc
            .seal_record(TLS_RECORD_APPLICATION_DATA, &buf[..take])?;
        this.enc_pos = 0;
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

pub async fn dial_vless_reality_on_stream<S>(
    stream: S,
    uuid: &[u8; 16],
    server_name: &str,
    reality_public_key: &[u8; 32],
    short_id: &[u8],
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<BoxedProxyStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_reality_params(server_name, reality_public_key, short_id, target)?;
    let vless = tokio::time::timeout(timeout, async move {
        let tls =
            RealityTlsStream::connect_on_stream(stream, server_name, reality_public_key, short_id)
                .await?;
        VlessStream::connect_on_stream(tls, uuid, target).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless-reality handshake timed out"))??;
    Ok(Box::new(vless))
}

pub async fn dial_vless_reality(
    addr: SocketAddr,
    uuid: &[u8; 16],
    server_name: &str,
    reality_public_key: &[u8; 32],
    short_id: &[u8],
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    validate_reality_params(server_name, reality_public_key, short_id, target)?;
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid vless-reality timeout")
        })?;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "vless-reality connect timed out")
        })??;
    let _ = tcp.set_nodelay(true);
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "vless-reality handshake timed out",
        ));
    }
    dial_vless_reality_on_stream(
        tcp,
        uuid,
        server_name,
        reality_public_key,
        short_id,
        target,
        remain,
    )
    .await
}

pub async fn dial_vless_reality_udp(
    addr: SocketAddr,
    uuid: &[u8; 16],
    server_name: &str,
    reality_public_key: &[u8; 32],
    short_id: &[u8],
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<BoxedProxyUdpSocket> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    validate_reality_params(server_name, reality_public_key, short_id, target)?;
    let hdr = encode_vless_request_header(uuid, VLESS_CMD_UDP, target)?;
    let stream: BoxedProxyStream = tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let mut tls =
            RealityTlsStream::connect_on_stream(tcp, server_name, reality_public_key, short_id)
                .await?;
        tls.write_all(&hdr).await?;
        tls.flush().await?;
        Ok::<BoxedProxyStream, io::Error>(Box::new(tls))
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "vless-reality udp handshake timed out",
        )
    })??;
    Ok(Arc::new(VlessUdpSocket::new(stream, target.clone())))
}
