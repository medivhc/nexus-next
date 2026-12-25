//! 统一 24 字节定长数据帧头与 AEAD/MAC 封包解包（R401）。
//!
//! 帧格式（网络大端字节序）：
//! - `byte 0`: `Ver(4) | Type(4)`，`VERSION = 2`
//! - `byte 1`: `Flags`（加密/压缩/多跳/小包冗余/同机房直通）
//! - `bytes 2..4`: `PayloadLen (u16)`（载荷长度，不含 24B 帧头与 16B 认证标签）
//! - `bytes 4..12`: `SessionId (u64)`
//! - `bytes 12..20`: `Counter / Nonce (u64)`
//! - `bytes 20..24`: `HopMeta`（`FLAG_HAS_HOP_HEADER` 置位时为 `[HopTTL(8), DstNodeShort(24)]`，否则全 0）
//! - 后续：`Payload (PayloadLen bytes) || Tag (16 bytes)`

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};

use crate::types::{CipherSuite, NodeShortId, SessionId};

pub const WIRE_VERSION: u8 = 2;
pub const HEADER_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const MAX_PAYLOAD_LEN: usize = u16::MAX as usize;

pub const FLAG_ENCRYPTED: u8 = 0x01;
pub const FLAG_COMPRESSED_LZ4: u8 = 0x02;
pub const FLAG_HAS_HOP_HEADER: u8 = 0x04;
pub const FLAG_REDUNDANT_DUP: u8 = 0x08;
pub const FLAG_PLAINTEXT_VPC: u8 = 0x10;

/// 帧类型（4-bit）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    HandshakeInit = 1,
    HandshakeResp = 2,
    DataL3 = 3,
    DataL4 = 4,
    Control = 5,
    FecShard = 6,
    PathChallenge = 7,
    PathResponse = 8,
    Keepalive = 9,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::HandshakeInit),
            2 => Some(Self::HandshakeResp),
            3 => Some(Self::DataL3),
            4 => Some(Self::DataL4),
            5 => Some(Self::Control),
            6 => Some(Self::FecShard),
            7 => Some(Self::PathChallenge),
            8 => Some(Self::PathResponse),
            9 => Some(Self::Keepalive),
            _ => None,
        }
    }
}

/// 多跳转发元数据（内嵌在 24B 帧头最后 4 字节，零额外头部解析）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopHeader {
    pub ttl: u8,
    pub dst: NodeShortId,
}

/// 24 字节定长传输无关帧头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub frame_type: FrameType,
    pub flags: u8,
    pub payload_len: u16,
    pub session_id: SessionId,
    pub counter: u64,
    pub hop: Option<HopHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    UnsupportedVersion(u8),
    InvalidFrameType(u8),
    PayloadTooLarge,
    LengthMismatch,
    AuthFailed,
    CipherMismatch,
}

impl FrameHeader {
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        let mut flags = self.flags;
        if self.hop.is_some() {
            flags |= FLAG_HAS_HOP_HEADER;
        } else {
            flags &= !FLAG_HAS_HOP_HEADER;
        }
        out[0] = (WIRE_VERSION << 4) | (self.frame_type as u8 & 0x0f);
        out[1] = flags;
        out[2..4].copy_from_slice(&self.payload_len.to_be_bytes());
        out[4..12].copy_from_slice(&self.session_id.0.to_be_bytes());
        out[12..20].copy_from_slice(&self.counter.to_be_bytes());
        if let Some(hop) = self.hop {
            out[20] = hop.ttl;
            out[21..24].copy_from_slice(&hop.dst.0);
        } else {
            out[20..24].copy_from_slice(&[0u8; 4]);
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < HEADER_LEN {
            return Err(FrameError::Truncated);
        }
        let ver = buf[0] >> 4;
        if ver != WIRE_VERSION {
            return Err(FrameError::UnsupportedVersion(ver));
        }
        let ty_raw = buf[0] & 0x0f;
        let frame_type = FrameType::from_u8(ty_raw).ok_or(FrameError::InvalidFrameType(ty_raw))?;
        let flags = buf[1];
        let payload_len = u16::from_be_bytes([buf[2], buf[3]]);
        let session_id = SessionId(u64::from_be_bytes(buf[4..12].try_into().unwrap()));
        let counter = u64::from_be_bytes(buf[12..20].try_into().unwrap());
        let hop = if (flags & FLAG_HAS_HOP_HEADER) != 0 {
            Some(HopHeader {
                ttl: buf[20],
                dst: NodeShortId([buf[21], buf[22], buf[23]]),
            })
        } else {
            None
        };
        Ok(Self {
            frame_type,
            flags,
            payload_len,
            session_id,
            counter,
            hop,
        })
    }
}

/// 从 64-bit counter 与 32-bit 方向/域前缀构造 96-bit AEAD Nonce。
#[inline]
pub fn make_nonce(domain: [u8; 4], counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&domain);
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

fn keyed_blake3_tag(key: &[u8; 32], header: &[u8; HEADER_LEN], payload: &[u8]) -> [u8; TAG_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(header);
    hasher.update(payload);
    let out = hasher.finalize();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&out.as_bytes()[..TAG_LEN]);
    tag
}

/// 常量时间 16 字节标签比较。
#[inline]
fn ct_eq_16(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 按协商的 `CipherSuite` 封包（24B 帧头作 AAD + 载荷 + 16B 标签）。
pub fn seal_frame(
    cipher: CipherSuite,
    key: &[u8; 32],
    nonce_domain: [u8; 4],
    mut header: FrameHeader,
    plaintext: &[u8],
) -> Result<Vec<u8>, FrameError> {
    if plaintext.len() > MAX_PAYLOAD_LEN {
        return Err(FrameError::PayloadTooLarge);
    }
    header.payload_len = plaintext.len() as u16;
    match cipher {
        CipherSuite::Aes256Gcm | CipherSuite::ChaCha20Poly1305 => {
            header.flags |= FLAG_ENCRYPTED;
            header.flags &= !FLAG_PLAINTEXT_VPC;
        }
        CipherSuite::PlaintextIntraVpc => {
            header.flags &= !FLAG_ENCRYPTED;
            header.flags |= FLAG_PLAINTEXT_VPC;
        }
    }

    let mut hdr_bytes = [0u8; HEADER_LEN];
    header.encode(&mut hdr_bytes);

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(plaintext);

    match cipher {
        CipherSuite::Aes256Gcm | CipherSuite::ChaCha20Poly1305 => {
            let alg = match cipher {
                CipherSuite::Aes256Gcm => &AES_256_GCM,
                CipherSuite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
                CipherSuite::PlaintextIntraVpc => unreachable!(),
            };
            let unbound = UnboundKey::new(alg, key).map_err(|_| FrameError::AuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let nonce = Nonce::assume_unique_for_key(make_nonce(nonce_domain, header.counter));
            let tag = aead
                .seal_in_place_separate_tag(nonce, Aad::from(&hdr_bytes), &mut out[HEADER_LEN..])
                .map_err(|_| FrameError::AuthFailed)?;
            out.extend_from_slice(tag.as_ref());
        }
        CipherSuite::PlaintextIntraVpc => {
            let tag = keyed_blake3_tag(key, &hdr_bytes, plaintext);
            out.extend_from_slice(&tag);
        }
    }
    Ok(out)
}

/// 按协商的 `CipherSuite` 验证并解包，返回 `(FrameHeader, plaintext)`。
pub fn open_frame(
    cipher: CipherSuite,
    key: &[u8; 32],
    nonce_domain: [u8; 4],
    packet: &[u8],
) -> Result<(FrameHeader, Vec<u8>), FrameError> {
    if packet.len() < HEADER_LEN + TAG_LEN {
        return Err(FrameError::Truncated);
    }
    let header = FrameHeader::decode(packet)?;
    let expected_len = HEADER_LEN + header.payload_len as usize + TAG_LEN;
    if packet.len() != expected_len {
        return Err(FrameError::LengthMismatch);
    }

    let mut hdr_bytes = [0u8; HEADER_LEN];
    hdr_bytes.copy_from_slice(&packet[..HEADER_LEN]);

    match cipher {
        CipherSuite::Aes256Gcm | CipherSuite::ChaCha20Poly1305 => {
            if (header.flags & FLAG_ENCRYPTED) == 0 || (header.flags & FLAG_PLAINTEXT_VPC) != 0 {
                return Err(FrameError::CipherMismatch);
            }
            let alg = match cipher {
                CipherSuite::Aes256Gcm => &AES_256_GCM,
                CipherSuite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
                CipherSuite::PlaintextIntraVpc => unreachable!(),
            };
            let unbound = UnboundKey::new(alg, key).map_err(|_| FrameError::AuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let nonce = Nonce::assume_unique_for_key(make_nonce(nonce_domain, header.counter));
            let mut work = packet[HEADER_LEN..].to_vec();
            let pt = aead
                .open_in_place(nonce, Aad::from(&hdr_bytes), &mut work)
                .map_err(|_| FrameError::AuthFailed)?;
            let pt_len = pt.len();
            work.truncate(pt_len);
            Ok((header, work))
        }
        CipherSuite::PlaintextIntraVpc => {
            if (header.flags & FLAG_PLAINTEXT_VPC) == 0 || (header.flags & FLAG_ENCRYPTED) != 0 {
                return Err(FrameError::CipherMismatch);
            }
            let payload = &packet[HEADER_LEN..HEADER_LEN + header.payload_len as usize];
            let mut got_tag = [0u8; TAG_LEN];
            got_tag.copy_from_slice(&packet[HEADER_LEN + header.payload_len as usize..]);
            let expected = keyed_blake3_tag(key, &hdr_bytes, payload);
            if !ct_eq_16(&got_tag, &expected) {
                return Err(FrameError::AuthFailed);
            }
            Ok((header, payload.to_vec()))
        }
    }
}
