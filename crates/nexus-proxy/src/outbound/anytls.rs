//! AnyTLS 出站协议实现（R407 / F407-1，兼容 `anytls-go` / `sing-box` / `mihomo` v2 线缆协议）。
//!
//! 安全边界：
//! - 严格限定 **TLS 1.3** + `webpki_roots`（支持测试附加受信任 CA `extra_roots`）；
//! - `allow_insecure_tls = true` 在打开任何套接字前 fail-closed 拒绝（`Unsupported`）；
//! - 认证前导发送 `SHA-256(password)` 原始 32 字节（绝不写入日志/错误文案）；
//! - 支持默认填充方案、`CMD_UPDATE_PADDING_SCHEME` 动态更新、心跳应答、多路复用与有界背压。

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::quic_transport::ensure_ring_crypto_provider;

use super::{validate_target, BoxedProxyStream, TargetAddr};

pub const ANYTLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

const ANYTLS_MAX_PSH_CHUNK: usize = 16384;
const ANYTLS_STREAM_CHAN_CAP: usize = 64;
const ANYTLS_WRITE_CHAN_CAP: usize = 128;

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

#[derive(Debug, Clone)]
enum PaddingRuleItem {
    Range(u16, u16),
    CheckMark,
}

#[derive(Debug, Clone)]
pub struct PaddingScheme {
    pub raw: String,
    pub md5_hex: String,
    pub stop: u32,
    rules: HashMap<u32, Vec<PaddingRuleItem>>,
}

impl PaddingScheme {
    pub fn parse(raw: &str) -> Self {
        let mut stop = 0u32;
        let mut rules = HashMap::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k == "stop" {
                if let Ok(n) = v.parse::<u32>() {
                    stop = n;
                }
                continue;
            }
            let Ok(pkt_idx) = k.parse::<u32>() else {
                continue;
            };
            let mut items = Vec::new();
            for token in v.split(',') {
                let tok = token.trim();
                if tok == "c" {
                    items.push(PaddingRuleItem::CheckMark);
                } else if let Some((lo_s, hi_s)) = tok.split_once('-') {
                    if let (Ok(lo), Ok(hi)) =
                        (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>())
                    {
                        items.push(PaddingRuleItem::Range(lo.min(hi), lo.max(hi)));
                    }
                }
            }
            if !items.is_empty() {
                rules.insert(pkt_idx, items);
            }
        }
        let md5_hex = format!("{:x}", md5::compute(raw.as_bytes()));
        Self {
            raw: raw.to_string(),
            md5_hex,
            stop,
            rules,
        }
    }

    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME)
    }

    fn sample_range(lo: u16, hi: u16) -> u16 {
        if lo >= hi {
            return lo;
        }
        let mut r = [0u8; 2];
        let _ = getrandom::fill(&mut r);
        let span = (hi - lo) as u32 + 1;
        lo + ((u16::from_be_bytes(r) as u32 % span) as u16)
    }

    /// 返回首包（`pkt = 0`）初始填充长度（位于 SHA-256 口令摘要之后）。
    pub fn initial_padding_len(&self) -> u16 {
        let Some(items) = self.rules.get(&0) else {
            return 0;
        };
        for item in items {
            if let PaddingRuleItem::Range(lo, hi) = *item {
                return Self::sample_range(lo, hi).min(1024);
            }
        }
        0
    }

    /// 计算第 `pkt` 个出站包需要附加的 `CMD_WASTE` 填充字节数（若超过 `stop` 返回 0）。
    pub fn waste_padding_for_pkt(&self, pkt: u32, payload_len: usize) -> usize {
        if pkt >= self.stop {
            return 0;
        }
        let Some(items) = self.rules.get(&pkt) else {
            return 0;
        };
        for item in items {
            match *item {
                PaddingRuleItem::CheckMark => {
                    if payload_len > 0 {
                        return 0;
                    }
                }
                PaddingRuleItem::Range(lo, hi) => {
                    let target = Self::sample_range(lo, hi) as usize;
                    if target > payload_len + 7 {
                        return (target - payload_len - 7).min(2048);
                    }
                    return 0;
                }
            }
        }
        0
    }
}

pub fn encode_anytls_frame(cmd: u8, stream_id: u32, data: &[u8]) -> io::Result<Vec<u8>> {
    let data_len = u16::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "anytls frame data too large"))?;
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn make_strict_tls13_client_config(
    extra_roots: &[CertificateDer<'static>],
) -> io::Result<Arc<ClientConfig>> {
    ensure_ring_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid extra root certificate for anytls",
            )
        })?;
    }
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| io::Error::other("failed to configure tls13 for anytls"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(super) fn validate_anytls_params(
    sni: &str,
    password: &str,
    allow_insecure_tls: bool,
    target: &TargetAddr,
) -> io::Result<ServerName<'static>> {
    if allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "anytls with allow_insecure_tls=true is rejected fail-closed",
        ));
    }
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "anytls password must not be empty",
        ));
    }
    if sni.is_empty() || sni != sni.trim() || sni.bytes().any(|b| b.is_ascii_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid anytls sni",
        ));
    }
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid anytls sni"))?;
    validate_target(target, false)?;
    target.encode_socks_addr()?;
    Ok(server_name)
}

enum StreamEvent {
    Data(Vec<u8>),
    Eof,
    Err(io::Error),
}

struct WriteCommand {
    bytes: Vec<u8>,
}

/// 已完成严格 TLS 1.3 握手与认证前导的 AnyTLS 多路复用会话。
pub struct AnyTlsSession {
    write_tx: mpsc::Sender<WriteCommand>,
    streams: Arc<StdMutex<HashMap<u32, mpsc::Sender<StreamEvent>>>>,
    padding: Arc<StdMutex<PaddingScheme>>,
    next_stream_id: AtomicU32,
    pkt_counter: AtomicU32,
}

impl AnyTlsSession {
    pub async fn connect_on_stream<S>(
        stream: S,
        sni: &str,
        password: &str,
        extra_roots: &[CertificateDer<'static>],
        timeout: Duration,
    ) -> io::Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anytls password must not be empty",
            ));
        }
        if sni.is_empty() || sni != sni.trim() || sni.bytes().any(|b| b.is_ascii_control()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid anytls sni",
            ));
        }
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid anytls sni"))?;
        let tls_cfg = make_strict_tls13_client_config(extra_roots)?;

        let tls = tokio::time::timeout(timeout, async move {
            TlsConnector::from(tls_cfg)
                .connect(server_name, stream)
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("anytls tls13 handshake failed: {}", e.kind()),
                    )
                })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls handshake timed out"))??;

        let scheme = PaddingScheme::default_scheme();
        let init_pad_len = scheme.initial_padding_len();
        let pw_hash = Sha256::digest(password.as_bytes());

        let settings_body = format!("v=2\nclient=nexus-proxy\npadding-md5={}\n", scheme.md5_hex);
        let settings_frame = encode_anytls_frame(CMD_SETTINGS, 0, settings_body.as_bytes())?;

        // Build auth preamble + CMD_SETTINGS coalesced
        let mut preamble =
            Vec::with_capacity(32 + 2 + init_pad_len as usize + settings_frame.len());
        preamble.extend_from_slice(&pw_hash);
        preamble.extend_from_slice(&init_pad_len.to_be_bytes());
        preamble.resize(32 + 2 + init_pad_len as usize, 0u8);
        preamble.extend_from_slice(&settings_frame);

        let (mut rd, mut wr) = tokio::io::split(tls);
        tokio::time::timeout(timeout, async {
            wr.write_all(&preamble).await?;
            wr.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls auth write timed out"))??;

        let (write_tx, mut write_rx) = mpsc::channel::<WriteCommand>(ANYTLS_WRITE_CHAN_CAP);
        let streams: Arc<StdMutex<HashMap<u32, mpsc::Sender<StreamEvent>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let padding = Arc::new(StdMutex::new(scheme));

        // Writer task: serializes all outbound frames with bounded channel backpressure.
        let streams_for_writer = Arc::clone(&streams);
        tokio::spawn(async move {
            while let Some(cmd) = write_rx.recv().await {
                if wr.write_all(&cmd.bytes).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            let drained: Vec<_> = streams_for_writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, tx)| tx)
                .collect();
            for tx in drained {
                let _ = tx.try_send(StreamEvent::Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session writer closed",
                )));
            }
        });

        // Reader demux task
        let streams_for_reader = Arc::clone(&streams);
        let padding_for_reader = Arc::clone(&padding);
        let write_tx_for_reader = write_tx.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                if rd.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; dlen];
                if dlen > 0 && rd.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match cmd {
                    CMD_WASTE | CMD_SERVER_SETTINGS | CMD_HEART_RESPONSE => {}
                    CMD_HEART_REQUEST => {
                        if let Ok(resp) = encode_anytls_frame(CMD_HEART_RESPONSE, sid, &[]) {
                            let _ = write_tx_for_reader.try_send(WriteCommand { bytes: resp });
                        }
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        if let Ok(text) = std::str::from_utf8(&payload) {
                            let updated = PaddingScheme::parse(text);
                            *padding_for_reader.lock().unwrap_or_else(|e| e.into_inner()) = updated;
                        }
                    }
                    CMD_ALERT => {
                        // Fatal server alert: terminate all active streams fail-closed without reflecting raw text.
                        break;
                    }
                    CMD_SYNACK => {
                        if !payload.is_empty() {
                            let tx = streams_for_reader
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&sid);
                            if let Some(tx) = tx {
                                let _ = tx
                                    .send(StreamEvent::Err(io::Error::new(
                                        io::ErrorKind::ConnectionRefused,
                                        "anytls stream rejected by server",
                                    )))
                                    .await;
                            }
                        }
                    }
                    CMD_PSH => {
                        let tx = streams_for_reader
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&sid)
                            .cloned();
                        if let Some(tx) = tx {
                            if tx.send(StreamEvent::Data(payload)).await.is_err() {
                                streams_for_reader
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&sid);
                            }
                        }
                    }
                    CMD_FIN => {
                        let tx = streams_for_reader
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&sid);
                        if let Some(tx) = tx {
                            let _ = tx.send(StreamEvent::Eof).await;
                        }
                    }
                    _ => {}
                }
            }
            // Session ended: notify all remaining streams cleanly.
            let drained: Vec<_> = streams_for_reader
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, tx)| tx)
                .collect();
            for tx in drained {
                let _ = tx.try_send(StreamEvent::Eof);
            }
        });

        Ok(Arc::new(Self {
            write_tx,
            streams,
            padding,
            next_stream_id: AtomicU32::new(1),
            pkt_counter: AtomicU32::new(1),
        }))
    }

    /// 在已有 AnyTLS 会话上打开一条代理目标流（`CMD_SYN` + `CMD_PSH(socks_addr)` + 可选 `CMD_WASTE`）。
    pub async fn open_stream(self: &Arc<Self>, target: &TargetAddr) -> io::Result<AnyTlsStream> {
        validate_target(target, false)?;
        let addr_bytes = target.encode_socks_addr()?;
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<StreamEvent>(ANYTLS_STREAM_CHAN_CAP);
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(stream_id, tx);

        let syn = encode_anytls_frame(CMD_SYN, stream_id, &[])?;
        let psh = encode_anytls_frame(CMD_PSH, stream_id, &addr_bytes)?;
        let pkt_idx = self.pkt_counter.fetch_add(1, Ordering::Relaxed);
        let waste_len = self
            .padding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waste_padding_for_pkt(pkt_idx, syn.len() + psh.len());

        let mut combined = Vec::with_capacity(
            syn.len() + psh.len() + if waste_len > 0 { 7 + waste_len } else { 0 },
        );
        combined.extend_from_slice(&syn);
        combined.extend_from_slice(&psh);
        if waste_len > 0 {
            let waste_payload = vec![0u8; waste_len];
            combined.extend_from_slice(&encode_anytls_frame(CMD_WASTE, 0, &waste_payload)?);
        }

        if self
            .write_tx
            .send(WriteCommand { bytes: combined })
            .await
            .is_err()
        {
            self.streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }

        Ok(AnyTlsStream {
            session: Arc::clone(self),
            stream_id,
            rx,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            pending_write: None,
            fin_sent: false,
        })
    }
}

type PendingWriteFuture = Pin<Box<dyn std::future::Future<Output = Result<(), ()>> + Send>>;

pub struct AnyTlsStream {
    session: Arc<AnyTlsSession>,
    stream_id: u32,
    rx: mpsc::Receiver<StreamEvent>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    pending_write: Option<PendingWriteFuture>,
    fin_sent: bool,
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.read_pos += take;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) | Poll::Ready(Some(StreamEvent::Eof)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamEvent::Err(e))) => {
                    this.eof = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Some(StreamEvent::Data(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.read_buf = data;
                    this.read_pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(fut) = this.pending_write.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.pending_write = None;
                }
                Poll::Ready(Err(())) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls session closed",
                    )));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(ANYTLS_MAX_PSH_CHUNK);
        let mut frame = encode_anytls_frame(CMD_PSH, this.stream_id, &buf[..take])?;
        let pkt_idx = this.session.pkt_counter.fetch_add(1, Ordering::Relaxed);
        let waste_len = this
            .session
            .padding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waste_padding_for_pkt(pkt_idx, frame.len());
        if waste_len > 0 {
            let waste = vec![0u8; waste_len];
            frame.extend_from_slice(&encode_anytls_frame(CMD_WASTE, 0, &waste)?);
        }

        match this
            .session
            .write_tx
            .try_send(WriteCommand { bytes: frame })
        {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let tx = this.session.write_tx.clone();
                let mut fut = Box::pin(async move { tx.send(cmd).await.map_err(|_| ()) });
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
                    Poll::Ready(Err(())) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls session closed",
                    ))),
                    Poll::Pending => {
                        this.pending_write = Some(fut);
                        Poll::Ready(Ok(take))
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.pending_write.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.pending_write = None;
                }
                Poll::Ready(Err(())) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls session closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.pending_write.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.pending_write = None;
                }
                Poll::Ready(Err(())) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls session closed",
                    )));
                }
            }
        }
        if !this.fin_sent {
            this.fin_sent = true;
            if let Ok(fin) = encode_anytls_frame(CMD_FIN, this.stream_id, &[]) {
                let _ = this.session.write_tx.try_send(WriteCommand { bytes: fin });
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.session
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
        if !self.fin_sent {
            self.fin_sent = true;
            if let Ok(fin) = encode_anytls_frame(CMD_FIN, self.stream_id, &[]) {
                let _ = self.session.write_tx.try_send(WriteCommand { bytes: fin });
            }
        }
    }
}

/// 在既有流上拨号 AnyTLS（供单跳与多跳代理链复用）。
pub async fn dial_anytls_on_stream<S>(
    stream: S,
    sni: &str,
    password: &str,
    target: &TargetAddr,
    extra_roots: &[CertificateDer<'static>],
    timeout: Duration,
) -> io::Result<BoxedProxyStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_anytls_params(sni, password, false, target)?;
    let session =
        AnyTlsSession::connect_on_stream(stream, sni, password, extra_roots, timeout).await?;
    let s = session.open_stream(target).await?;
    Ok(Box::new(s))
}

/// 严格 TLS 1.3 拨号 AnyTLS TCP 出站。
pub async fn dial_anytls_with_roots(
    addr: SocketAddr,
    sni: &str,
    password: &str,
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
    validate_anytls_params(sni, password, false, target)?;
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid anytls timeout"))?;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "anytls connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "anytls handshake timed out",
        ));
    }
    dial_anytls_on_stream(tcp, sni, password, target, extra_roots, remain).await
}
