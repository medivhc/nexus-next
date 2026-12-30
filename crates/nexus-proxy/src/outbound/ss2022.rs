//! 标准 Shadowsocks-2022 (SIP022) TCP 与 UDP 出站实现（R407 / F407-1）。
//!
//! 严格遵循 SIP022 规范：
//! - 支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`；
//! - Base64 PSK 长度在打开套接字前强校验，且全链路 `Zeroizing` 擦除；
//! - 会话子密钥采用标准 `blake3::derive_key("shadowsocks 2022 session subkey", psk || salt)[..key_len]`；
//! - ±30 秒时间戳抗重放 + 请求盐回显绑定 + UDP 64 位滑动重放窗口；
//! - 有界接收缓冲（绝不因恶意分片导致无界 OOM）+ 泛型可链式 `Ss2022Stream<S>`；
//! - 历史自定义 `OutboundSpec::ShadowsocksAead` 保持隔离 fail-closed 不变。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use zeroize::Zeroizing;

use crate::quic_transport::ct_eq;

use super::{
    validate_target, BoxedProxyUdpSocket, ProxyUdpSocket, TargetAddr, UdpRecvFuture, UdpSendFuture,
    MAX_UDP_DATAGRAM_BYTES,
};

const SIP022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SIP022_TAG_LEN: usize = 16;
const SIP022_NONCE_LEN: usize = 12;
const SIP022_MAX_SEND_CHUNK: usize = 0x3FFF;
const SIP022_MAX_PADDING: usize = 900;
const SIP022_MAX_TIMESTAMP_DIFF_SECS: u64 = 30;
const SIP022_MAX_UDP_SESSIONS: usize = 256;

/// 标准 Shadowsocks-2022 (SIP022) 加密算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Cipher {
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn parse_method(method: &str) -> Option<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    fn ring_algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// 在打开任何套接字前校验并解码 SIP022 Base64 PSK（绝不泄露 PSK 内容）。
pub fn validate_ss2022_psk(
    cipher: Ss2022Cipher,
    psk_base64: &str,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if psk_base64.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid shadowsocks-2022 psk",
        ));
    }
    let decoded = BASE64_STD
        .decode(psk_base64)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shadowsocks-2022 psk"))?;
    if decoded.len() != cipher.key_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid shadowsocks-2022 psk length",
        ));
    }
    Ok(Zeroizing::new(decoded))
}

/// SIP022 标准会话子密钥派生：`blake3::derive_key("shadowsocks 2022 session subkey", psk || salt)[..key_len]`。
pub fn derive_ss2022_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let mut material = Zeroizing::new(Vec::with_capacity(psk.len() + salt.len()));
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let derived = blake3::derive_key(SIP022_SUBKEY_CONTEXT, &material);
    Zeroizing::new(derived[..key_len].to_vec())
}

fn make_aead_key(cipher: Ss2022Cipher, key: &[u8]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(cipher.ring_algorithm(), key)
        .map_err(|_| io::Error::other("ss2022 invalid aead key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn inc_le_nonce_checked(nonce: &mut [u8; SIP022_NONCE_LEN]) -> io::Result<()> {
    if nonce.iter().all(|&b| b == 0xFF) {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "ss2022 nonce space exhausted",
        ));
    }
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
    Ok(())
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `draft-irtf-cfrg-xchacha` 标准 XChaCha20-Poly1305 子密钥与 IETF 12B Nonce 派生。
pub fn xchacha20_poly1305_subkey_and_nonce(
    key: &[u8; 32],
    xnonce: &[u8; 24],
) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let k = chacha20::Key::from(*key);
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&xnonce[..16]);
    let sub = chacha20::hchacha::<chacha20::R20>(&k, &prefix.into());
    let mut sub_bytes = Zeroizing::new([0u8; 32]);
    sub_bytes.copy_from_slice(sub.as_slice());
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&xnonce[16..24]);
    (sub_bytes, ietf_nonce)
}

pub fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    xnonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let (subkey, ietf_nonce) = xchacha20_poly1305_subkey_and_nonce(key, xnonce);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*subkey)
        .map_err(|_| io::Error::other("xchacha20 key init failed"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    let tag = aead
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(ietf_nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| io::Error::other("xchacha20 seal failed"))?;
    buf.extend_from_slice(tag.as_ref());
    Ok(buf)
}

pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    xnonce: &[u8; 24],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> io::Result<Vec<u8>> {
    if ciphertext_and_tag.len() < SIP022_TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "xchacha20 ciphertext too short",
        ));
    }
    let (subkey, ietf_nonce) = xchacha20_poly1305_subkey_and_nonce(key, xnonce);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &*subkey)
        .map_err(|_| io::Error::other("xchacha20 key init failed"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = ciphertext_and_tag.to_vec();
    let pt = aead
        .open_in_place(
            Nonce::assume_unique_for_key(ietf_nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "xchacha20 auth failed"))?;
    Ok(pt.to_vec())
}

// ============================================================================
// SIP022 TCP Stream (`Ss2022Stream<S>` — 泛型可链式，有界接收缓冲)
// ============================================================================

enum ReadState {
    Salt,
    RespHeader,
    InitialPayload(usize),
    ChunkLen,
    ChunkBody(usize),
}

pub struct Ss2022Stream<S> {
    inner: S,
    cipher: Ss2022Cipher,
    psk: Zeroizing<Vec<u8>>,
    client_salt: Vec<u8>,
    enc_key: LessSafeKey,
    enc_nonce: [u8; SIP022_NONCE_LEN],
    enc_buf: Vec<u8>,
    enc_pos: usize,
    dec_key: Option<LessSafeKey>,
    dec_nonce: [u8; SIP022_NONCE_LEN],
    read_state: ReadState,
    raw_in: Vec<u8>,
    dec_buf: Vec<u8>,
    dec_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Ss2022Stream<S> {
    /// 在任意底层流上发起标准 SIP022 TCP 客户端握手（支持直连 TCP 或多跳代理链）。
    pub async fn connect_on_stream(
        mut inner: S,
        cipher: Ss2022Cipher,
        psk_base64: &str,
        target: &TargetAddr,
    ) -> io::Result<Self> {
        let psk = validate_ss2022_psk(cipher, psk_base64)?;
        validate_target(target, false)?;
        let socks_addr = target.encode_socks_addr()?;

        let salt_len = cipher.salt_len();
        let mut client_salt = vec![0u8; salt_len];
        getrandom::fill(&mut client_salt).map_err(|_| io::Error::other("ss2022 rng failed"))?;

        let enc_subkey = derive_ss2022_session_subkey(&psk, &client_salt, cipher.key_len());
        let enc_key = make_aead_key(cipher, &enc_subkey)?;
        let mut enc_nonce = [0u8; SIP022_NONCE_LEN];

        // Variable header: ATYP|ADDR|PORT + padding_len(u16BE, 1..=64) + padding
        let mut pad_byte = [0u8; 1];
        getrandom::fill(&mut pad_byte).map_err(|_| io::Error::other("ss2022 rng failed"))?;
        let pad_len = 1 + (pad_byte[0] as usize % 64);
        let mut var_hdr = Vec::with_capacity(socks_addr.len() + 2 + pad_len);
        var_hdr.extend_from_slice(&socks_addr);
        var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
        let pad_start = var_hdr.len();
        var_hdr.resize(pad_start + pad_len, 0u8);
        getrandom::fill(&mut var_hdr[pad_start..])
            .map_err(|_| io::Error::other("ss2022 rng failed"))?;

        // Fixed header (11B): type=0x00 | timestamp(u64BE) | var_hdr_len(u16BE)
        let mut fixed_hdr = Vec::with_capacity(11);
        fixed_hdr.push(0x00);
        fixed_hdr.extend_from_slice(&unix_secs_now().to_be_bytes());
        fixed_hdr.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

        let n0 = Nonce::assume_unique_for_key(enc_nonce);
        inc_le_nonce_checked(&mut enc_nonce)?;
        let tag0 = enc_key
            .seal_in_place_separate_tag(n0, Aad::empty(), &mut fixed_hdr)
            .map_err(|_| io::Error::other("ss2022 seal fixed header"))?;

        let n1 = Nonce::assume_unique_for_key(enc_nonce);
        inc_le_nonce_checked(&mut enc_nonce)?;
        let tag1 = enc_key
            .seal_in_place_separate_tag(n1, Aad::empty(), &mut var_hdr)
            .map_err(|_| io::Error::other("ss2022 seal variable header"))?;

        // Coalesce salt + fixed_hdr + tag0 + var_hdr + tag1 into a single write.
        let mut wire = Vec::with_capacity(
            client_salt.len() + fixed_hdr.len() + SIP022_TAG_LEN + var_hdr.len() + SIP022_TAG_LEN,
        );
        wire.extend_from_slice(&client_salt);
        wire.extend_from_slice(&fixed_hdr);
        wire.extend_from_slice(tag0.as_ref());
        wire.extend_from_slice(&var_hdr);
        wire.extend_from_slice(tag1.as_ref());
        inner.write_all(&wire).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            cipher,
            psk,
            client_salt,
            enc_key,
            enc_nonce,
            enc_buf: Vec::new(),
            enc_pos: 0,
            dec_key: None,
            dec_nonce: [0u8; SIP022_NONCE_LEN],
            read_state: ReadState::Salt,
            raw_in: Vec::new(),
            dec_buf: Vec::new(),
            dec_pos: 0,
        })
    }

    fn needed_wire_bytes(&self) -> usize {
        match self.read_state {
            ReadState::Salt => self.cipher.salt_len(),
            ReadState::RespHeader => 1 + 8 + self.cipher.salt_len() + 2 + SIP022_TAG_LEN,
            ReadState::InitialPayload(len) => len + SIP022_TAG_LEN,
            ReadState::ChunkLen => 2 + SIP022_TAG_LEN,
            ReadState::ChunkBody(len) => len + SIP022_TAG_LEN,
        }
    }

    fn advance_read_state(&mut self) -> io::Result<bool> {
        let needed = self.needed_wire_bytes();
        if self.raw_in.len() < needed {
            return Ok(false);
        }
        let mut frame: Vec<u8> = self.raw_in.drain(..needed).collect();
        match self.read_state {
            ReadState::Salt => {
                if ct_eq(&frame, &self.client_salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 reflected server salt rejected",
                    ));
                }
                let dec_subkey =
                    derive_ss2022_session_subkey(&self.psk, &frame, self.cipher.key_len());
                self.dec_key = Some(make_aead_key(self.cipher, &dec_subkey)?);
                self.read_state = ReadState::RespHeader;
                Ok(true)
            }
            ReadState::RespHeader => {
                let dec_key = self
                    .dec_key
                    .as_ref()
                    .ok_or_else(|| io::Error::other("ss2022 missing dec key"))?;
                let n = Nonce::assume_unique_for_key(self.dec_nonce);
                inc_le_nonce_checked(&mut self.dec_nonce)?;
                let pt = dec_key
                    .open_in_place(n, Aad::empty(), &mut frame)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "ss2022 bad response header")
                    })?;
                let salt_len = self.cipher.salt_len();
                if pt.len() != 1 + 8 + salt_len + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 response header length mismatch",
                    ));
                }
                if pt[0] != 0x01 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 invalid response stream type",
                    ));
                }
                let server_ts = u64::from_be_bytes(pt[1..9].try_into().expect("8B"));
                if server_ts.abs_diff(unix_secs_now()) > SIP022_MAX_TIMESTAMP_DIFF_SECS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 server timestamp outside anti-replay window",
                    ));
                }
                if !ct_eq(&pt[9..9 + salt_len], &self.client_salt) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 response request-salt mismatch",
                    ));
                }
                let init_len = u16::from_be_bytes([pt[9 + salt_len], pt[10 + salt_len]]) as usize;
                if init_len > 0 {
                    self.read_state = ReadState::InitialPayload(init_len);
                } else {
                    self.read_state = ReadState::ChunkLen;
                }
                Ok(true)
            }
            ReadState::InitialPayload(_) => {
                let dec_key = self
                    .dec_key
                    .as_ref()
                    .ok_or_else(|| io::Error::other("ss2022 missing dec key"))?;
                let n = Nonce::assume_unique_for_key(self.dec_nonce);
                inc_le_nonce_checked(&mut self.dec_nonce)?;
                let pt = dec_key
                    .open_in_place(n, Aad::empty(), &mut frame)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "ss2022 bad initial payload")
                    })?;
                self.dec_buf = pt.to_vec();
                self.dec_pos = 0;
                self.read_state = ReadState::ChunkLen;
                Ok(true)
            }
            ReadState::ChunkLen => {
                let dec_key = self
                    .dec_key
                    .as_ref()
                    .ok_or_else(|| io::Error::other("ss2022 missing dec key"))?;
                let n = Nonce::assume_unique_for_key(self.dec_nonce);
                inc_le_nonce_checked(&mut self.dec_nonce)?;
                let pt = dec_key
                    .open_in_place(n, Aad::empty(), &mut frame)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "ss2022 bad chunk length tag")
                    })?;
                let chunk_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                self.read_state = ReadState::ChunkBody(chunk_len);
                Ok(true)
            }
            ReadState::ChunkBody(_) => {
                let dec_key = self
                    .dec_key
                    .as_ref()
                    .ok_or_else(|| io::Error::other("ss2022 missing dec key"))?;
                let n = Nonce::assume_unique_for_key(self.dec_nonce);
                inc_le_nonce_checked(&mut self.dec_nonce)?;
                let pt = dec_key
                    .open_in_place(n, Aad::empty(), &mut frame)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "ss2022 bad chunk body tag")
                    })?;
                self.dec_buf = pt.to_vec();
                self.dec_pos = 0;
                self.read_state = ReadState::ChunkLen;
                Ok(true)
            }
        }
    }

    fn seal_chunk(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let len_val = data.len() as u16;
        let mut len_buf = len_val.to_be_bytes().to_vec();
        let n1 = Nonce::assume_unique_for_key(self.enc_nonce);
        inc_le_nonce_checked(&mut self.enc_nonce)?;
        let tag1 = self
            .enc_key
            .seal_in_place_separate_tag(n1, Aad::empty(), &mut len_buf)
            .map_err(|_| io::Error::other("ss2022 seal chunk len"))?;

        let mut body = data.to_vec();
        let n2 = Nonce::assume_unique_for_key(self.enc_nonce);
        inc_le_nonce_checked(&mut self.enc_nonce)?;
        let tag2 = self
            .enc_key
            .seal_in_place_separate_tag(n2, Aad::empty(), &mut body)
            .map_err(|_| io::Error::other("ss2022 seal chunk body"))?;

        let mut out = Vec::with_capacity(2 + SIP022_TAG_LEN + body.len() + SIP022_TAG_LEN);
        out.extend_from_slice(&len_buf);
        out.extend_from_slice(tag1.as_ref());
        out.extend_from_slice(&body);
        out.extend_from_slice(tag2.as_ref());
        Ok(out)
    }

    fn poll_drain_enc(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.enc_pos < self.enc_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.enc_buf[self.enc_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss2022 write zero",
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

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncRead for Ss2022Stream<S> {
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
            if this.advance_read_state()? {
                continue;
            }
            // 有界读取：仅读取当前状态尚缺的精确字节数（上限 65551B），杜绝无界内存增长。
            let needed = this.needed_wire_bytes();
            let missing = needed.saturating_sub(this.raw_in.len()).min(8192);
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp[..missing]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if this.raw_in.is_empty()
                            && matches!(this.read_state, ReadState::Salt | ReadState::ChunkLen)
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss2022 truncated frame",
                        )));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AsyncWrite for Ss2022Stream<S> {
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
        let take = buf.len().min(SIP022_MAX_SEND_CHUNK);
        this.enc_buf = this.seal_chunk(&buf[..take])?;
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

pub async fn dial_ss2022_tcp(
    addr: SocketAddr,
    cipher: Ss2022Cipher,
    psk_base64: &str,
    target: &TargetAddr,
) -> io::Result<Ss2022Stream<TcpStream>> {
    if addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid outbound server port",
        ));
    }
    let _ = validate_ss2022_psk(cipher, psk_base64)?;
    validate_target(target, false)?;
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    Ss2022Stream::connect_on_stream(tcp, cipher, psk_base64, target).await
}

// ============================================================================
// SIP022 UDP (`Ss2022UdpSocket` — AES-ECB+GCM & XChaCha20-Poly1305)
// ============================================================================

#[derive(Default)]
struct ReplayWindow64 {
    initialized: bool,
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow64 {
    fn check_and_record(&mut self, packet_id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = packet_id;
            self.bitmap = 1;
            return true;
        }
        if packet_id > self.highest {
            let shift = packet_id - self.highest;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = packet_id;
            return true;
        }
        let diff = self.highest - packet_id;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}

pub struct Ss2022UdpSocket {
    socket: UdpSocket,
    server_addr: SocketAddr,
    cipher: Ss2022Cipher,
    psk: Zeroizing<Vec<u8>>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    client_subkey: Option<LessSafeKey>,
    replay_windows: Mutex<HashMap<u64, ReplayWindow64>>,
}

impl Ss2022UdpSocket {
    pub async fn connect(
        server_addr: SocketAddr,
        cipher: Ss2022Cipher,
        psk_base64: &str,
    ) -> io::Result<BoxedProxyUdpSocket> {
        if server_addr.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid outbound server port",
            ));
        }
        let psk = validate_ss2022_psk(cipher, psk_base64)?;
        let mut sid_bytes = [0u8; 8];
        getrandom::fill(&mut sid_bytes).map_err(|_| io::Error::other("ss2022 rng failed"))?;
        let client_session_id = u64::from_be_bytes(sid_bytes);

        let client_subkey = match cipher {
            Ss2022Cipher::Aes128Gcm | Ss2022Cipher::Aes256Gcm => {
                let sub = derive_ss2022_session_subkey(&psk, &sid_bytes, cipher.key_len());
                Some(make_aead_key(cipher, &sub)?)
            }
            Ss2022Cipher::ChaCha20Poly1305 => None,
        };

        let bind_addr: SocketAddr = match server_addr.ip() {
            IpAddr::V4(v4) if v4.is_loopback() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            }
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(v6) if v6.is_loopback() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
            }
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Arc::new(Self {
            socket,
            server_addr,
            cipher,
            psk,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
            client_subkey,
            replay_windows: Mutex::new(HashMap::new()),
        }))
    }

    fn encrypt_aes_separate_header(&self, block: &mut [u8; 16]) -> io::Result<()> {
        let mut arr = Array::from(*block);
        match self.cipher {
            Ss2022Cipher::Aes128Gcm => {
                let key_arr: [u8; 16] = self
                    .psk
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::other("aes128 key len"))?;
                let cipher = Aes128::new(&Array::from(key_arr));
                cipher.encrypt_block(&mut arr);
            }
            Ss2022Cipher::Aes256Gcm => {
                let key_arr: [u8; 32] = self
                    .psk
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::other("aes256 key len"))?;
                let cipher = Aes256::new(&Array::from(key_arr));
                cipher.encrypt_block(&mut arr);
            }
            Ss2022Cipher::ChaCha20Poly1305 => {
                return Err(io::Error::other(
                    "chacha20 does not use aes separate header",
                ));
            }
        }
        block.copy_from_slice(arr.as_slice());
        Ok(())
    }

    fn decrypt_aes_separate_header(&self, block: &mut [u8; 16]) -> io::Result<()> {
        let mut arr = Array::from(*block);
        match self.cipher {
            Ss2022Cipher::Aes128Gcm => {
                let key_arr: [u8; 16] = self
                    .psk
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::other("aes128 key len"))?;
                let cipher = Aes128::new(&Array::from(key_arr));
                cipher.decrypt_block(&mut arr);
            }
            Ss2022Cipher::Aes256Gcm => {
                let key_arr: [u8; 32] = self
                    .psk
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::other("aes256 key len"))?;
                let cipher = Aes256::new(&Array::from(key_arr));
                cipher.decrypt_block(&mut arr);
            }
            Ss2022Cipher::ChaCha20Poly1305 => {
                return Err(io::Error::other(
                    "chacha20 does not use aes separate header",
                ));
            }
        }
        block.copy_from_slice(arr.as_slice());
        Ok(())
    }

    fn check_replay(&self, server_session_id: u64, server_packet_id: u64) -> bool {
        let mut guard = self
            .replay_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&server_session_id) && guard.len() >= SIP022_MAX_UDP_SESSIONS {
            if let Some(&evict_key) = guard.keys().next() {
                guard.remove(&evict_key);
            }
        }
        guard
            .entry(server_session_id)
            .or_default()
            .check_and_record(server_packet_id)
    }
}

fn decode_socks_addr_slice(buf: &[u8]) -> io::Result<(TargetAddr, usize)> {
    let atyp = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing socks atyp"))?;
    match atyp {
        0x01 => {
            if buf.len() < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated ipv4 socks addr",
                ));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((TargetAddr::new(ip.to_string(), port), 7))
        }
        0x04 => {
            if buf.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated ipv6 socks addr",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((TargetAddr::new(ip.to_string(), port), 19))
        }
        0x03 => {
            let dlen = *buf.get(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated domain length")
            })? as usize;
            if dlen == 0 || buf.len() < 2 + dlen + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid domain socks addr",
                ));
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Ok((TargetAddr::new(host, port), 4 + dlen))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socks atyp",
        )),
    }
}

impl ProxyUdpSocket for Ss2022UdpSocket {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr) -> UdpSendFuture<'a> {
        Box::pin(async move {
            if payload.len() > MAX_UDP_DATAGRAM_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ss2022 udp payload too large",
                ));
            }
            validate_target(target, false)?;
            let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
            if packet_id == u64::MAX {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "ss2022 udp packet id exhausted",
                ));
            }
            let addr_bytes = target.encode_socks_addr()?;
            let mut body = Vec::with_capacity(1 + 8 + 2 + addr_bytes.len() + payload.len());
            body.push(0x00); // client packet type
            body.extend_from_slice(&unix_secs_now().to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
            body.extend_from_slice(&addr_bytes);
            body.extend_from_slice(payload);

            let packet = match self.cipher {
                Ss2022Cipher::Aes128Gcm | Ss2022Cipher::Aes256Gcm => {
                    let mut sep_hdr = [0u8; 16];
                    sep_hdr[..8].copy_from_slice(&self.client_session_id.to_be_bytes());
                    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&sep_hdr[4..16]);
                    self.encrypt_aes_separate_header(&mut sep_hdr)?;

                    let subkey = self
                        .client_subkey
                        .as_ref()
                        .ok_or_else(|| io::Error::other("ss2022 missing client subkey"))?;
                    let tag = subkey
                        .seal_in_place_separate_tag(
                            Nonce::assume_unique_for_key(nonce),
                            Aad::empty(),
                            &mut body,
                        )
                        .map_err(|_| io::Error::other("ss2022 udp seal failed"))?;
                    let mut out = Vec::with_capacity(16 + body.len() + SIP022_TAG_LEN);
                    out.extend_from_slice(&sep_hdr);
                    out.extend_from_slice(&body);
                    out.extend_from_slice(tag.as_ref());
                    out
                }
                Ss2022Cipher::ChaCha20Poly1305 => {
                    let mut xnonce = [0u8; 24];
                    getrandom::fill(&mut xnonce)
                        .map_err(|_| io::Error::other("ss2022 rng failed"))?;
                    let mut pt = Vec::with_capacity(16 + body.len());
                    pt.extend_from_slice(&self.client_session_id.to_be_bytes());
                    pt.extend_from_slice(&packet_id.to_be_bytes());
                    pt.extend_from_slice(&body);
                    let key_arr: [u8; 32] = self
                        .psk
                        .as_slice()
                        .try_into()
                        .map_err(|_| io::Error::other("ss2022 chacha key len"))?;
                    let ct = xchacha20_poly1305_seal(&key_arr, &xnonce, &[], &pt)?;
                    let mut out = Vec::with_capacity(24 + ct.len());
                    out.extend_from_slice(&xnonce);
                    out.extend_from_slice(&ct);
                    out
                }
            };

            self.socket.send_to(&packet, self.server_addr).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> UdpRecvFuture<'a> {
        Box::pin(async move {
            let mut buf = vec![0u8; 65535];
            let (n, peer) = self.socket.recv_from(&mut buf).await?;
            if peer != self.server_addr {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp packet from unexpected source",
                ));
            }
            let raw = &buf[..n];
            let (server_session_id, server_packet_id, body) = match self.cipher {
                Ss2022Cipher::Aes128Gcm | Ss2022Cipher::Aes256Gcm => {
                    if raw.len() < 16 + SIP022_TAG_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 udp packet too short",
                        ));
                    }
                    let mut sep_hdr = [0u8; 16];
                    sep_hdr.copy_from_slice(&raw[..16]);
                    self.decrypt_aes_separate_header(&mut sep_hdr)?;
                    let sid = u64::from_be_bytes(sep_hdr[..8].try_into().expect("8B"));
                    let pid = u64::from_be_bytes(sep_hdr[8..16].try_into().expect("8B"));
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&sep_hdr[4..16]);

                    let subkey_bytes = derive_ss2022_session_subkey(
                        &self.psk,
                        &sep_hdr[..8],
                        self.cipher.key_len(),
                    );
                    let aead = make_aead_key(self.cipher, &subkey_bytes)?;
                    let mut ct = raw[16..].to_vec();
                    let pt = aead
                        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut ct)
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp auth failed")
                        })?;
                    (sid, pid, pt.to_vec())
                }
                Ss2022Cipher::ChaCha20Poly1305 => {
                    if raw.len() < 24 + 16 + SIP022_TAG_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 chacha udp packet too short",
                        ));
                    }
                    let mut xnonce = [0u8; 24];
                    xnonce.copy_from_slice(&raw[..24]);
                    let key_arr: [u8; 32] = self
                        .psk
                        .as_slice()
                        .try_into()
                        .map_err(|_| io::Error::other("ss2022 chacha key len"))?;
                    let pt = xchacha20_poly1305_open(&key_arr, &xnonce, &[], &raw[24..])?;
                    if pt.len() < 16 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss2022 chacha udp plaintext too short",
                        ));
                    }
                    let sid = u64::from_be_bytes(pt[..8].try_into().expect("8B"));
                    let pid = u64::from_be_bytes(pt[8..16].try_into().expect("8B"));
                    (sid, pid, pt[16..].to_vec())
                }
            };

            // Body: type(1=0x01) | ts(8) | client_session_id(8) | pad_len(2) | pad | ATYP|ADDR|PORT | payload
            if body.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp response body too short",
                ));
            }
            if body[0] != 0x01 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp invalid response type",
                ));
            }
            let server_ts = u64::from_be_bytes(body[1..9].try_into().expect("8B"));
            if server_ts.abs_diff(unix_secs_now()) > SIP022_MAX_TIMESTAMP_DIFF_SECS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp timestamp outside anti-replay window",
                ));
            }
            let echoed_client_sid = u64::from_be_bytes(body[9..17].try_into().expect("8B"));
            if echoed_client_sid != self.client_session_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp client session id mismatch",
                ));
            }
            let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
            if pad_len > SIP022_MAX_PADDING || body.len() < 19 + pad_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp invalid padding length",
                ));
            }
            if !self.check_replay(server_session_id, server_packet_id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss2022 udp replayed packet rejected",
                ));
            }
            let after_pad = &body[19 + pad_len..];
            let (target, consumed) = decode_socks_addr_slice(after_pad)?;
            validate_target(&target, false).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ss2022 udp invalid target")
            })?;
            let payload = after_pad[consumed..].to_vec();
            Ok((payload, target))
        })
    }
}
