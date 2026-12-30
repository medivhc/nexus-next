//! Hysteria2 出站实现（R407 / F407-1）：
//! - 复用共享 `quic_transport`（严格 TLS 1.3 + 可选 SHA-256 叶证书固定 + 可选 Salamander UDP 混淆）；
//! - RFC 9114 HTTP/3 控制流 + `POST /auth`（要求状态 `233`）+ 完整 RFC 7541 Appendix B QPACK Huffman 解码；
//! - `HybridBrutalBbrController`（`up_mbps == 0` 或服务端 `Hysteria-CC-RX: auto` 走 BBRv3，否则走 Brutal）；
//! - TCP `0x401` 流分帧 + RFC 9221 QUIC Datagram UDP 分片/重组与有界会话表（上限 1024）。

use std::any::Any;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use noq::{Connection, Endpoint, RecvStream, SendStream};
use noq_proto::congestion::{Bbr3Config, Controller, ControllerFactory, ControllerMetrics};
use noq_proto::RttEstimator;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::quic_transport::{connect_strict_quic, validate_quic_sni, QuicClientOptions};

use super::{
    validate_target, BoxedProxyStream, BoxedProxyUdpSocket, ProxyUdpSocket, TargetAddr,
    UdpRecvFuture, UdpSendFuture, MAX_UDP_DATAGRAM_BYTES,
};

pub const HYSTERIA2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HY2_TCP_REQ_TYPE: u64 = 0x401;
const MAX_H3_HEADER_BYTES: usize = 16 * 1024;
const MAX_HY2_ADDR_BYTES: usize = 2048;
const MAX_HY2_MSG_BYTES: usize = 2048;
const MAX_HY2_PAD_BYTES: usize = 4096;
pub const MAX_HY2_UDP_SESSIONS: usize = 1024;
const MAX_HY2_FRAGMENTS: usize = 16;
const HY2_UDP_SESSION_CHAN_CAP: usize = 64;
const HY2_FRAG_TTL: Duration = Duration::from_secs(5);

// ============================================================================
// QUIC Varint Helpers (RFC 9000 §16)
// ============================================================================

pub(crate) fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> io::Result<()> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else if val < (1 << 62) {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "quic varint overflow",
        ));
    }
    Ok(())
}

pub(crate) fn quic_varint_len(val: u64) -> usize {
    if val < (1 << 6) {
        1
    } else if val < (1 << 14) {
        2
    } else if val < (1 << 30) {
        4
    } else {
        8
    }
}

pub(crate) fn decode_quic_varint_slice(buf: &[u8]) -> io::Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated quic varint"))?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated quic varint",
        ));
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3F) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

// ============================================================================
// RFC 7541 Appendix B Huffman Decoder + Minimal QPACK (RFC 9204)
// ============================================================================

/// RFC 7541 Appendix B exact `(code, bit_len)` table for symbols 0..=255.
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

#[derive(Default)]
struct HuffNode {
    children: [u16; 2], // 0 = absent
    symbol: Option<u8>,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode::default()];
        for (sym, &(code, bits)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..bits).rev() {
                let bit = ((code >> shift) & 1) as usize;
                if nodes[cur].children[bit] == 0 {
                    let next_idx = nodes.len() as u16;
                    nodes.push(HuffNode::default());
                    nodes[cur].children[bit] = next_idx;
                }
                cur = nodes[cur].children[bit] as usize;
            }
            nodes[cur].symbol = Some(sym as u8);
        }
        nodes
    })
}

/// 解码 RFC 7541 Appendix B Huffman 字符串（供 QPACK HTTP/3 响应头解码，兼容真实 `quic-go/http3` 服务端）。
pub fn huffman_decode(input: &[u8]) -> io::Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut cur = 0usize;
    let mut bits_since_root = 0u8;
    let mut all_ones_since_root = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            bits_since_root = bits_since_root.saturating_add(1);
            if bit == 0 {
                all_ones_since_root = false;
            }
            let next = trie[cur].children[bit] as usize;
            if next == 0 {
                // EOS path is all 1s; if we hit absent edge with non-1 or >= 8 bits, invalid.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid huffman code",
                ));
            }
            cur = next;
            if let Some(sym) = trie[cur].symbol {
                out.push(sym);
                cur = 0;
                bits_since_root = 0;
                all_ones_since_root = true;
            }
        }
    }
    if cur != 0 && (!all_ones_since_root || bits_since_root > 7) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid huffman EOS padding",
        ));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    for &b in input {
        let (code, len) = HUFFMAN_TABLE[b as usize];
        acc = (acc << len) | (code as u64);
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        let final_byte = (((acc << pad) | ((1u64 << pad) - 1)) & 0xFF) as u8;
        out.push(final_byte);
    }
    out
}

fn qpack_encode_prefixed_int(first_mask: u8, prefix_bits: u8, mut val: usize, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7F) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn qpack_decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> io::Result<(usize, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated qpack int"))?;
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (first as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut pos = 1usize;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated qpack int"))?;
        pos += 1;
        let term = ((b & 0x7F) as usize)
            .checked_shl(shift)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "qpack int overflow"))?;
        val = val
            .checked_add(term)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "qpack int overflow"))?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
        if shift > 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "qpack int too large",
            ));
        }
    }
}

fn qpack_decode_string(buf: &[u8], prefix_bits: u8) -> io::Result<(String, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated qpack string"))?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len, consumed) = qpack_decode_prefixed_int(buf, prefix_bits)?;
    if buf.len() < consumed + len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated qpack string bytes",
        ));
    }
    let raw = &buf[consumed..consumed + len];
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 qpack header"))?;
    Ok((s, consumed + len))
}

fn qpack_static_entry(index: usize) -> Option<(&'static str, &'static str)> {
    match index {
        0 => Some((":authority", "")),
        1 => Some((":path", "/")),
        15 => Some((":method", "CONNECT")),
        17 => Some((":method", "GET")),
        20 => Some((":method", "POST")),
        23 => Some((":scheme", "https")),
        24 => Some((":status", "103")),
        25 => Some((":status", "200")),
        26 => Some((":status", "304")),
        27 => Some((":status", "404")),
        28 => Some((":status", "503")),
        63 => Some((":status", "100")),
        64 => Some((":status", "204")),
        65 => Some((":status", "206")),
        66 => Some((":status", "302")),
        67 => Some((":status", "400")),
        68 => Some((":status", "403")),
        69 => Some((":status", "421")),
        70 => Some((":status", "425")),
        71 => Some((":status", "500")),
        _ => None,
    }
}

fn qpack_encode_literal_header(name: &str, value: &str, out: &mut Vec<u8>) {
    // 001 N(0) H(0) name_len(3-bit prefix) + name + H(0) val_len(7-bit prefix) + val
    qpack_encode_prefixed_int(0x20, 3, name.len(), out);
    out.extend_from_slice(name.as_bytes());
    qpack_encode_prefixed_int(0x00, 7, value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

fn build_h3_auth_headers_block(password: &str, down_mbps: u64) -> Vec<u8> {
    let mut blk = Vec::with_capacity(256 + password.len());
    // Required Insert Count = 0, Delta Base = 0
    blk.push(0x00);
    blk.push(0x00);
    // :method: POST (static idx 20 -> 0xC0 | 20 = 0xD4)
    blk.push(0xD4);
    // :scheme: https (static idx 23 -> 0xC0 | 23 = 0xD7)
    blk.push(0xD7);
    // :authority: hysteria (static name ref idx 0 -> 0x50 + literal "hysteria")
    blk.push(0x50);
    qpack_encode_prefixed_int(0x00, 7, "hysteria".len(), &mut blk);
    blk.extend_from_slice(b"hysteria");
    // :path: /auth (static name ref idx 1 -> 0x51 + literal "/auth")
    blk.push(0x51);
    qpack_encode_prefixed_int(0x00, 7, "/auth".len(), &mut blk);
    blk.extend_from_slice(b"/auth");

    qpack_encode_literal_header("hysteria-auth", password, &mut blk);
    let rx_bps = down_mbps.saturating_mul(125_000);
    qpack_encode_literal_header("hysteria-cc-rx", &rx_bps.to_string(), &mut blk);

    // Random printable ASCII padding (64..=127 bytes)
    let mut rnd = [0u8; 96];
    let _ = getrandom::fill(&mut rnd);
    let pad_len = 64 + (rnd[0] as usize % 32);
    let pad: String = rnd[1..1 + pad_len]
        .iter()
        .map(|&b| (b'a' + (b % 26)) as char)
        .collect();
    qpack_encode_literal_header("hysteria-padding", &pad, &mut blk);
    blk
}

/// 解码 QPACK 响应头区块（要求 `Required Insert Count == 0`，支持静态索引、静态名引用与 Huffman 字符串）。
pub fn decode_qpack_headers(block: &[u8]) -> io::Result<Vec<(String, String)>> {
    if block.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated qpack header block",
        ));
    }
    let (ric, c1) = qpack_decode_prefixed_int(block, 8)?;
    if ric != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "qpack dynamic table entries unsupported",
        ));
    }
    let (_, c2) = qpack_decode_prefixed_int(&block[c1..], 7)?;
    let mut pos = c1 + c2;
    let mut headers = Vec::new();

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T xxxxxx
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_decode_prefixed_int(&block[pos..], 6)?;
            pos += used;
            if is_static {
                if let Some((k, v)) = qpack_static_entry(idx) {
                    headers.push((k.to_string(), v.to_string()));
                }
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 01 N T xxxx
            let is_static = (b & 0x10) != 0;
            let (idx, used) = qpack_decode_prefixed_int(&block[pos..], 4)?;
            pos += used;
            let (val, vused) = qpack_decode_string(&block[pos..], 7)?;
            pos += vused;
            if is_static {
                if let Some((k, _)) = qpack_static_entry(idx) {
                    headers.push((k.to_string(), val));
                }
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 001 N H xxx
            let (name, nused) = qpack_decode_string(&block[pos..], 3)?;
            pos += nused;
            let (val, vused) = qpack_decode_string(&block[pos..], 7)?;
            pos += vused;
            headers.push((name.to_ascii_lowercase(), val));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported qpack field representation",
            ));
        }
    }
    Ok(headers)
}

// ============================================================================
// Hybrid Brutal / BBRv3 Congestion Controller (`noq_proto::congestion`)
// ============================================================================

#[derive(Debug, Default)]
pub struct BrutalSharedRate {
    target_bps: AtomicU64, // 0 => BBRv3 active, >0 => Brutal active
}

impl BrutalSharedRate {
    pub fn new(initial_bps: u64) -> Self {
        Self {
            target_bps: AtomicU64::new(initial_bps),
        }
    }

    pub fn set_target_bps(&self, bps: u64) {
        self.target_bps.store(bps, Ordering::Relaxed);
    }

    pub fn target_bps(&self) -> u64 {
        self.target_bps.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub struct HybridBrutalBbrFactory {
    shared: Arc<BrutalSharedRate>,
}

impl HybridBrutalBbrFactory {
    pub fn new(shared: Arc<BrutalSharedRate>) -> Self {
        Self { shared }
    }
}

impl ControllerFactory for HybridBrutalBbrFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = Arc::new(Bbr3Config::default()).build(now, current_mtu);
        Box::new(HybridBrutalBbrController {
            bbr,
            shared: Arc::clone(&self.shared),
            epoch: now,
            current_mtu: current_mtu.max(1200),
            smoothed_rtt: Duration::from_millis(50),
            slots: [(0, 0, 0); 5],
        })
    }
}

#[derive(Debug)]
struct HybridBrutalBbrController {
    bbr: Box<dyn Controller>,
    shared: Arc<BrutalSharedRate>,
    epoch: Instant,
    current_mtu: u16,
    smoothed_rtt: Duration,
    slots: [(u64, u64, u64); 5], // (slot_sec, acked_pkts, lost_pkts)
}

impl HybridBrutalBbrController {
    fn slot_mut(&mut self, now: Instant) -> &mut (u64, u64, u64) {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec % 5) as usize;
        if self.slots[idx].0 != sec {
            self.slots[idx] = (sec, 0, 0);
        }
        &mut self.slots[idx]
    }

    fn ack_rate(&self) -> f64 {
        let mut acked = 0u64;
        let mut lost = 0u64;
        for &(_, a, l) in &self.slots {
            acked = acked.saturating_add(a);
            lost = lost.saturating_add(l);
        }
        let total = acked.saturating_add(lost);
        if total < 20 {
            1.0
        } else {
            (acked as f64 / total as f64).clamp(0.8, 1.0)
        }
    }

    fn brutal_pacing_rate(&self, target_bps: u64) -> u64 {
        let ack_rate = self.ack_rate();
        let raw = ((target_bps as f64) / ack_rate).round() as u64;
        let max_rate = target_bps.saturating_mul(5) / 4;
        raw.clamp(65_536, max_rate.max(65_536))
    }

    fn brutal_window(&self, target_bps: u64) -> u64 {
        let pacing = self.brutal_pacing_rate(target_bps);
        let rtt_s = self.smoothed_rtt.as_secs_f64().max(0.01);
        let bdp2 = (pacing as f64 * rtt_s * 2.0) as u64;
        bdp2.max(10 * self.current_mtu as u64)
    }
}

impl Controller for HybridBrutalBbrController {
    fn on_sent(&mut self, now: Instant, bytes: u64, largest_pn: u64) {
        self.bbr.on_sent(now, bytes, largest_pn);
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64) {
        self.bbr.on_packet_sent(now, bytes, pn);
    }

    fn on_cwnd_limited(&mut self) {
        self.bbr.on_cwnd_limited();
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        pn: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.smoothed_rtt = rtt.get();
        let slot = self.slot_mut(now);
        slot.1 = slot.1.saturating_add(1);
        self.bbr.on_ack(now, sent, bytes, pn, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        lost_bytes: u64,
        largest_lost_pn: u64,
    ) {
        if self.shared.target_bps() == 0 {
            self.bbr.on_congestion_event(
                now,
                sent,
                is_persistent_congestion,
                is_ecn,
                lost_bytes,
                largest_lost_pn,
            );
        }
        // In Brutal mode, intentionally do NOT halve cwnd on congestion events.
    }

    fn on_packet_lost(&mut self, lost_bytes: u16, pn: u64, now: Instant) {
        let slot = self.slot_mut(now);
        slot.2 = slot.2.saturating_add(1);
        self.bbr.on_packet_lost(lost_bytes, pn, now);
    }

    fn on_spurious_congestion_event(&mut self) {
        self.bbr.on_spurious_congestion_event();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu.max(1200);
        self.bbr.on_mtu_update(new_mtu);
    }

    fn on_ack_frequency_update(
        &mut self,
        ack_eliciting_threshold: u64,
        requested_max_ack_delay: Duration,
    ) {
        self.bbr
            .on_ack_frequency_update(ack_eliciting_threshold, requested_max_ack_delay);
    }

    fn window(&self) -> u64 {
        let target = self.shared.target_bps();
        if target > 0 {
            self.brutal_window(target)
        } else {
            self.bbr.window()
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let target = self.shared.target_bps();
        if target > 0 {
            let pacing = self.brutal_pacing_rate(target);
            let mut m = ControllerMetrics::default();
            m.congestion_window = self.brutal_window(target);
            m.pacing_rate = Some(pacing);
            m.bandwidth_estimate = Some(pacing.saturating_mul(8));
            m
        } else {
            self.bbr.metrics()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            shared: Arc::clone(&self.shared),
            epoch: self.epoch,
            current_mtu: self.current_mtu,
            smoothed_rtt: self.smoothed_rtt,
            slots: self.slots,
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// ============================================================================
// Hysteria2 Session (HTTP/3 Auth + TCP `0x401` + RFC 9221 UDP Demux)
// ============================================================================

#[derive(Clone)]
pub struct Hysteria2Config {
    pub addr: SocketAddr,
    pub sni: String,
    pub password: String,
    pub obfs_salamander_password: Option<String>,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub cert_sha256_pin: Option<[u8; 32]>,
    pub allow_insecure_tls: bool,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

pub(super) fn validate_hysteria2_config(cfg: &Hysteria2Config) -> io::Result<()> {
    if cfg.allow_insecure_tls {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hysteria2 with allow_insecure_tls=true is rejected fail-closed",
        ));
    }
    if cfg.addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hysteria2 server port",
        ));
    }
    if cfg.password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hysteria2 password must not be empty",
        ));
    }
    let _ = validate_quic_sni(&cfg.sni)?;
    if let Some(psk) = &cfg.obfs_salamander_password {
        if psk.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "salamander password must be at least 4 bytes",
            ));
        }
    }
    Ok(())
}

struct FragmentReassembly {
    created: Instant,
    target: TargetAddr,
    frag_count: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    total_bytes: usize,
}

struct UdpSessionEntry {
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    inflight: HashMap<u16, FragmentReassembly>,
}

pub struct Hysteria2Session {
    endpoint: Endpoint,
    conn: Connection,
    _control_stream: SendStream, // Keep alive for connection lifetime (RFC 9114 §6.2.1)
    udp_enabled: bool,
    udp_sessions: Arc<StdMutex<HashMap<u32, UdpSessionEntry>>>,
    next_udp_session_id: AtomicU32,
    next_udp_packet_id: AtomicU16,
    demux_started: AtomicBool,
}

/// 区分 QUIC 严格 TLS 握手阶段与 Hysteria2 HTTP/3 `/auth` 阶段的连接结果（便于脱敏外部探针精确计数）。
pub enum Hysteria2ConnectError {
    PreValidation(io::Error),
    QuicTlsFailed(io::Error),
    AuthFailed(io::Error),
}

impl From<Hysteria2ConnectError> for io::Error {
    fn from(err: Hysteria2ConnectError) -> Self {
        match err {
            Hysteria2ConnectError::PreValidation(e)
            | Hysteria2ConnectError::QuicTlsFailed(e)
            | Hysteria2ConnectError::AuthFailed(e) => e,
        }
    }
}

impl Hysteria2Session {
    pub async fn connect(
        cfg: &Hysteria2Config,
        timeout: Duration,
    ) -> Result<Arc<Self>, Hysteria2ConnectError> {
        validate_hysteria2_config(cfg).map_err(Hysteria2ConnectError::PreValidation)?;

        let shared_rate = Arc::new(BrutalSharedRate::new(0));
        let cc_factory = Arc::new(HybridBrutalBbrFactory::new(Arc::clone(&shared_rate)));
        let opts = QuicClientOptions {
            alpn_protocols: vec![b"h3".to_vec()],
            extra_roots: cfg.extra_roots.clone(),
            cert_sha256_pin: cfg.cert_sha256_pin,
            allow_insecure_tls: false,
            enable_datagrams: true,
            congestion_factory: Some(cc_factory),
            keep_alive: Some(Duration::from_secs(15)),
            disable_gso: cfg.obfs_salamander_password.is_some(),
        };

        let deadline = tokio::time::Instant::now() + timeout;
        let (endpoint, conn) = connect_strict_quic(
            cfg.addr,
            &cfg.sni,
            &opts,
            cfg.obfs_salamander_password.as_deref(),
            timeout,
        )
        .await
        .map_err(Hysteria2ConnectError::QuicTlsFailed)?;

        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            conn.close(0u32.into(), b"");
            endpoint.close(0u32.into(), b"");
            return Err(Hysteria2ConnectError::AuthFailed(io::Error::new(
                io::ErrorKind::TimedOut,
                "hysteria2 auth timed out",
            )));
        }

        let auth_res = tokio::time::timeout(remain, async {
            // 1. Open HTTP/3 client control uni stream (DO NOT finish it!)
            let mut ctrl = conn.open_uni().await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "hysteria2 open_uni failed",
                )
            })?;
            let mut settings_payload = Vec::with_capacity(16);
            encode_quic_varint(0x01, &mut settings_payload)?; // QPACK_MAX_TABLE_CAPACITY = 0
            encode_quic_varint(0, &mut settings_payload)?;
            encode_quic_varint(0x07, &mut settings_payload)?; // QPACK_BLOCKED_STREAMS = 0
            encode_quic_varint(0, &mut settings_payload)?;
            encode_quic_varint(0x33, &mut settings_payload)?; // H3_DATAGRAM = 1
            encode_quic_varint(1, &mut settings_payload)?;

            let mut ctrl_init = Vec::with_capacity(8 + settings_payload.len());
            encode_quic_varint(0x00, &mut ctrl_init)?; // Control stream type
            encode_quic_varint(0x04, &mut ctrl_init)?; // SETTINGS frame
            encode_quic_varint(settings_payload.len() as u64, &mut ctrl_init)?;
            ctrl_init.extend_from_slice(&settings_payload);
            ctrl.write_all(&ctrl_init).await?;
            ctrl.flush().await?;

            // Spawn background server uni-stream drainer
            let conn_uni = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = conn_uni.accept_uni().await {
                    tokio::spawn(async move {
                        let mut scratch = [0u8; 1024];
                        while let Ok(n) = AsyncReadExt::read(&mut uni, &mut scratch).await {
                            if n == 0 {
                                break;
                            }
                        }
                    });
                }
            });

            // 2. HTTP/3 POST /auth request
            let (mut send, mut recv) = conn.open_bi().await.map_err(|_| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "hysteria2 open_bi failed")
            })?;
            let hdr_block = build_h3_auth_headers_block(&cfg.password, cfg.down_mbps);
            let mut frame = Vec::with_capacity(8 + hdr_block.len());
            encode_quic_varint(0x01, &mut frame)?; // HEADERS frame
            encode_quic_varint(hdr_block.len() as u64, &mut frame)?;
            frame.extend_from_slice(&hdr_block);
            send.write_all(&frame).await?;
            send.finish().map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "hysteria2 auth finish failed")
            })?;

            // 3. Read HTTP/3 response HEADERS frame
            let headers = loop {
                let ftype = read_quic_varint(&mut recv).await?;
                let flen = read_quic_varint(&mut recv).await? as usize;
                if flen > MAX_H3_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "hysteria2 h3 frame exceeds limit",
                    ));
                }
                let mut fdata = vec![0u8; flen];
                if flen > 0 {
                    AsyncReadExt::read_exact(&mut recv, &mut fdata).await?;
                }
                if ftype == 0x01 {
                    break decode_qpack_headers(&fdata)?;
                }
            };

            let status = headers
                .iter()
                .find(|(k, _)| k == ":status")
                .map(|(_, v)| v.as_str());
            if status != Some("233") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "hysteria2 auth rejected",
                ));
            }
            let udp_enabled = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-udp"))
                .is_some_and(|(_, v)| v.eq_ignore_ascii_case("true"));

            if cfg.up_mbps > 0 {
                if let Some((_, rx_str)) = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-cc-rx"))
                {
                    if let Ok(server_rx) = rx_str.trim().parse::<u64>() {
                        if server_rx > 0 {
                            let client_tx = cfg.up_mbps.saturating_mul(125_000);
                            shared_rate.set_target_bps(client_tx.min(server_rx));
                        }
                    }
                }
            }

            Ok::<(SendStream, bool), io::Error>((ctrl, udp_enabled))
        })
        .await;

        let (ctrl, udp_enabled) = match auth_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                conn.close(0u32.into(), b"");
                endpoint.close(0u32.into(), b"");
                return Err(Hysteria2ConnectError::AuthFailed(e));
            }
            Err(_) => {
                conn.close(0u32.into(), b"");
                endpoint.close(0u32.into(), b"");
                return Err(Hysteria2ConnectError::AuthFailed(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hysteria2 auth timed out",
                )));
            }
        };

        Ok(Arc::new(Self {
            endpoint,
            conn,
            _control_stream: ctrl,
            udp_enabled,
            udp_sessions: Arc::new(StdMutex::new(HashMap::new())),
            next_udp_session_id: AtomicU32::new(1),
            next_udp_packet_id: AtomicU16::new(1),
            demux_started: AtomicBool::new(false),
        }))
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    /// 打开 Hysteria2 TCP 流（`0x401` 请求 + 响应状态校验）。
    pub async fn open_tcp(
        self: &Arc<Self>,
        target: &TargetAddr,
        timeout: Duration,
    ) -> io::Result<BoxedProxyStream> {
        validate_target(target, false)?;
        let addr_str = target.host_port();
        if addr_str.len() > MAX_HY2_ADDR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hysteria2 target address too long",
            ));
        }

        let (send, recv) = tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = self.conn.open_bi().await.map_err(|_| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "hysteria2 open_bi failed")
            })?;
            let mut rnd = [0u8; 48];
            let _ = getrandom::fill(&mut rnd);
            let pad_len = 16 + (rnd[0] as usize % 32);

            let mut req = Vec::with_capacity(16 + addr_str.len() + pad_len);
            encode_quic_varint(HY2_TCP_REQ_TYPE, &mut req)?;
            encode_quic_varint(addr_str.len() as u64, &mut req)?;
            req.extend_from_slice(addr_str.as_bytes());
            encode_quic_varint(pad_len as u64, &mut req)?;
            req.extend_from_slice(&rnd[1..1 + pad_len]);
            send.write_all(&req).await?;
            send.flush().await?;

            // Read response: status(1B) | msg_len(varint) | msg | pad_len(varint) | pad
            let mut status = [0u8; 1];
            AsyncReadExt::read_exact(&mut recv, &mut status).await?;
            let msg_len = read_quic_varint(&mut recv).await? as usize;
            if msg_len > MAX_HY2_MSG_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hysteria2 tcp response message too large",
                ));
            }
            if msg_len > 0 {
                let mut discard = vec![0u8; msg_len];
                AsyncReadExt::read_exact(&mut recv, &mut discard).await?;
            }
            let rpad_len = read_quic_varint(&mut recv).await? as usize;
            if rpad_len > MAX_HY2_PAD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hysteria2 tcp response padding too large",
                ));
            }
            if rpad_len > 0 {
                let mut discard = vec![0u8; rpad_len];
                AsyncReadExt::read_exact(&mut recv, &mut discard).await?;
            }
            if status[0] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "hysteria2 tcp rejected",
                ));
            }
            Ok::<(SendStream, RecvStream), io::Error>((send, recv))
        })
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "hysteria2 tcp request timed out")
        })??;

        Ok(Box::new(Hysteria2TcpStream {
            send,
            recv,
            _session: Arc::clone(self),
        }))
    }

    /// 创建有界 Hysteria2 UDP 会话（RFC 9221 QUIC Datagram）。
    pub fn open_udp(self: &Arc<Self>) -> io::Result<BoxedProxyUdpSocket> {
        if !self.udp_enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria2 server does not enable udp",
            ));
        }
        if self.conn.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hysteria2 quic datagrams unavailable",
            ));
        }

        let session_id = self.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(HY2_UDP_SESSION_CHAN_CAP);
        {
            let mut guard = self.udp_sessions.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_HY2_UDP_SESSIONS {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    "hysteria2 udp session table full",
                ));
            }
            guard.insert(
                session_id,
                UdpSessionEntry {
                    tx,
                    inflight: HashMap::new(),
                },
            );
        }

        self.ensure_udp_demux_started();
        Ok(Arc::new(Hysteria2UdpSocket {
            session: Arc::clone(self),
            session_id,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }

    fn ensure_udp_demux_started(self: &Arc<Self>) {
        if self
            .demux_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let conn = self.conn.clone();
        let sessions = Arc::clone(&self.udp_sessions);
        tokio::spawn(async move {
            while let Ok(dgram) = conn.read_datagram().await {
                if let Ok(parsed) = decode_hy2_udp_message(&dgram) {
                    let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = guard.get_mut(&parsed.session_id) {
                        // Prune expired fragments
                        let now = Instant::now();
                        entry.inflight.retain(|_, f| {
                            now.saturating_duration_since(f.created) <= HY2_FRAG_TTL
                        });

                        if parsed.frag_count == 1 {
                            let _ = entry.tx.try_send((parsed.payload, parsed.target));
                        } else if parsed.frag_count >= 2
                            && (parsed.frag_count as usize) <= MAX_HY2_FRAGMENTS
                            && parsed.frag_id < parsed.frag_count
                        {
                            // Keep inflight map bounded (max 8 concurrent fragmented packets per session)
                            if !entry.inflight.contains_key(&parsed.packet_id)
                                && entry.inflight.len() >= 8
                            {
                                if let Some(&oldest) = entry.inflight.keys().next() {
                                    entry.inflight.remove(&oldest);
                                }
                            }
                            let reasm =
                                entry.inflight.entry(parsed.packet_id).or_insert_with(|| {
                                    FragmentReassembly {
                                        created: now,
                                        target: parsed.target.clone(),
                                        frag_count: parsed.frag_count,
                                        parts: vec![None; parsed.frag_count as usize],
                                        received: 0,
                                        total_bytes: 0,
                                    }
                                });
                            if reasm.frag_count == parsed.frag_count {
                                let fidx = parsed.frag_id as usize;
                                if reasm.parts[fidx].is_none()
                                    && reasm.total_bytes.saturating_add(parsed.payload.len())
                                        <= MAX_UDP_DATAGRAM_BYTES
                                {
                                    reasm.total_bytes += parsed.payload.len();
                                    reasm.parts[fidx] = Some(parsed.payload);
                                    reasm.received += 1;
                                }
                                if reasm.received == reasm.frag_count as usize {
                                    if let Some(done) = entry.inflight.remove(&parsed.packet_id) {
                                        let mut full = Vec::with_capacity(done.total_bytes);
                                        for part in done.parts.into_iter().flatten() {
                                            full.extend_from_slice(&part);
                                        }
                                        let _ = entry.tx.try_send((full, done.target));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Connection closed: drop all session senders so readers observe EOF/error cleanly.
            sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        });
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

impl Drop for Hysteria2Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

pub struct Hysteria2TcpStream {
    send: SendStream,
    recv: RecvStream,
    _session: Arc<Hysteria2Session>,
}

impl AsyncRead for Hysteria2TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().send), cx)
    }
}

// ============================================================================
// Hysteria2 UDP Framing (`SessionID|PacketID|FragID|FragCount|AddrLen|Addr|Data`)
// ============================================================================

struct DecodedHy2Udp {
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    target: TargetAddr,
    payload: Vec<u8>,
}

fn parse_host_port_str(s: &str) -> io::Result<TargetAddr> {
    let (host, port_s) = if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest
            .split_once("]:")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid hy2 ipv6 addr"))?;
        (ip, tail)
    } else {
        s.rsplit_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid hy2 addr"))?
    };
    let port: u16 = port_s
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hy2 port"))?;
    let target = TargetAddr::new(host, port);
    validate_target(&target, false)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hy2 target"))?;
    Ok(target)
}

fn decode_hy2_udp_message(buf: &[u8]) -> io::Result<DecodedHy2Udp> {
    if buf.len() < 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hy2 udp datagram too short",
        ));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || (frag_count as usize) > MAX_HY2_FRAGMENTS || frag_id >= frag_count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hy2 udp fragment header",
        ));
    }
    let (addr_len_u64, vlen) = decode_quic_varint_slice(&buf[8..])?;
    let addr_len = addr_len_u64 as usize;
    if addr_len == 0 || addr_len > MAX_HY2_ADDR_BYTES || buf.len() < 8 + vlen + addr_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hy2 udp addr length",
        ));
    }
    let addr_str = std::str::from_utf8(&buf[8 + vlen..8 + vlen + addr_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 hy2 udp addr"))?;
    let target = parse_host_port_str(addr_str)?;
    let payload = buf[8 + vlen + addr_len..].to_vec();
    Ok(DecodedHy2Udp {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        target,
        payload,
    })
}

pub fn encode_hy2_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr_str: &str,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        8 + quic_varint_len(addr_str.len() as u64) + addr_str.len() + payload.len(),
    );
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_quic_varint(addr_str.len() as u64, &mut out)?;
    out.extend_from_slice(addr_str.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub struct Hysteria2UdpSocket {
    session: Arc<Hysteria2Session>,
    session_id: u32,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

impl Drop for Hysteria2UdpSocket {
    fn drop(&mut self) {
        self.session
            .udp_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.session_id);
    }
}

impl ProxyUdpSocket for Hysteria2UdpSocket {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr) -> UdpSendFuture<'a> {
        Box::pin(async move {
            if payload.len() > MAX_UDP_DATAGRAM_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "hy2 udp payload too large",
                ));
            }
            validate_target(target, false)?;
            let addr_str = target.host_port();
            if addr_str.len() > MAX_HY2_ADDR_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "hy2 udp target addr too long",
                ));
            }
            let max_dgram = self.session.conn.max_datagram_size().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "quic datagrams unavailable")
            })?;
            let hdr_len = 8 + quic_varint_len(addr_str.len() as u64) + addr_str.len();
            let max_chunk = max_dgram
                .checked_sub(hdr_len)
                .filter(|&c| c > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "hy2 udp header exceeds quic mtu",
                    )
                })?;

            if payload.len() <= max_chunk {
                let frame = encode_hy2_udp_message(self.session_id, 0, 0, 1, &addr_str, payload)?;
                self.session
                    .conn
                    .send_datagram_wait(Bytes::from(frame))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "hy2 send_datagram failed")
                    })?;
                return Ok(());
            }

            let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
            if chunks.len() > MAX_HY2_FRAGMENTS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "hy2 udp payload requires too many fragments",
                ));
            }
            let mut pid = self
                .session
                .next_udp_packet_id
                .fetch_add(1, Ordering::Relaxed);
            if pid == 0 {
                pid = self
                    .session
                    .next_udp_packet_id
                    .fetch_add(1, Ordering::Relaxed)
                    .max(1);
            }
            let frag_count = chunks.len() as u8;
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let frame = encode_hy2_udp_message(
                    self.session_id,
                    pid,
                    idx as u8,
                    frag_count,
                    &addr_str,
                    chunk,
                )?;
                self.session
                    .conn
                    .send_datagram_wait(Bytes::from(frame))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "hy2 send_datagram frag failed")
                    })?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> UdpRecvFuture<'a> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "hy2 udp session closed")
            })
        })
    }
}

pub async fn dial_hysteria2_tcp(
    cfg: &Hysteria2Config,
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<BoxedProxyStream> {
    validate_hysteria2_config(cfg)?;
    validate_target(target, false)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let session = Hysteria2Session::connect(cfg, timeout)
        .await
        .map_err(io::Error::from)?;
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "hysteria2 tcp timed out",
        ));
    }
    session.open_tcp(target, remain).await
}

pub async fn dial_hysteria2_udp(
    cfg: &Hysteria2Config,
    timeout: Duration,
) -> io::Result<BoxedProxyUdpSocket> {
    validate_hysteria2_config(cfg)?;
    let session = Hysteria2Session::connect(cfg, timeout)
        .await
        .map_err(io::Error::from)?;
    session.open_udp()
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn qpack_huffman_decodes_real_hysteria2_auth_headers() {
        let mut blk = vec![0x00, 0x00]; // RIC=0, DeltaBase=0
                                        // :status (static name ref idx 24 -> 0x5F, 24-15=9) with Huffman-encoded "233"
        qpack_encode_prefixed_int(0x50, 4, 24, &mut blk);
        let h_233 = huffman_encode(b"233");
        qpack_encode_prefixed_int(0x80, 7, h_233.len(), &mut blk);
        blk.extend_from_slice(&h_233);

        // Literal Huffman name "hysteria-udp" + Huffman value "true"
        let h_udp_k = huffman_encode(b"hysteria-udp");
        let h_udp_v = huffman_encode(b"true");
        qpack_encode_prefixed_int(0x28, 3, h_udp_k.len(), &mut blk);
        blk.extend_from_slice(&h_udp_k);
        qpack_encode_prefixed_int(0x80, 7, h_udp_v.len(), &mut blk);
        blk.extend_from_slice(&h_udp_v);

        // Literal Huffman name "hysteria-cc-rx" + Huffman value "auto"
        let h_cc_k = huffman_encode(b"hysteria-cc-rx");
        let h_cc_v = huffman_encode(b"auto");
        qpack_encode_prefixed_int(0x28, 3, h_cc_k.len(), &mut blk);
        blk.extend_from_slice(&h_cc_k);
        qpack_encode_prefixed_int(0x80, 7, h_cc_v.len(), &mut blk);
        blk.extend_from_slice(&h_cc_v);

        let decoded = decode_qpack_headers(&blk).unwrap();
        assert_eq!(
            decoded,
            vec![
                (":status".to_string(), "233".to_string()),
                ("hysteria-udp".to_string(), "true".to_string()),
                ("hysteria-cc-rx".to_string(), "auto".to_string()),
            ]
        );
    }

    #[test]
    fn brutal_cc_does_not_halve_window_on_congestion_event() {
        let shared = Arc::new(BrutalSharedRate::new(10_000_000)); // 10 MB/s
        let factory = Arc::new(HybridBrutalBbrFactory::new(Arc::clone(&shared)));
        let now = Instant::now();
        let mut ctrl = factory.build(now, 1200);
        let w_before = ctrl.window();
        assert!(w_before >= 12_000);
        let m_before = ctrl.metrics();
        assert_eq!(m_before.pacing_rate, Some(10_000_000));

        // Congestion event must NOT halve Brutal window
        ctrl.on_congestion_event(now, now, false, false, 12000, 100);
        assert_eq!(ctrl.window(), w_before);

        // Simulate 10% packet loss over 30 packets -> pacing increases to ~10_000_000 / 0.9
        let mut brutal = ctrl
            .into_any()
            .downcast::<HybridBrutalBbrController>()
            .expect("HybridBrutalBbrController");
        for _ in 0..27 {
            brutal.slot_mut(now).1 += 1;
        }
        for pn in 27..30 {
            brutal.on_packet_lost(1200, pn, now);
        }
        let pacing = brutal.metrics().pacing_rate.unwrap();
        assert!(pacing > 10_500_000 && pacing <= 12_500_000);

        // Switching target_bps to 0 falls back to BBRv3 cleanly
        shared.set_target_bps(0);
        assert!(brutal.window() > 0);
    }
}
