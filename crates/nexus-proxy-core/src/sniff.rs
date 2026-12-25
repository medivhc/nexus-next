//! TLS SNI / HTTP Host / QUIC v1 Initial SNI 零拷贝嗅探引擎（R406 / F406-2）。
//!
//! 解决浏览器启用 DoH 或客户端直连字面 IP 时无法命中域名规则的痛点：
//! - TLS 1.0–1.3 ClientHello SNI（RFC 6066 `server_name` 扩展 `0x0000`）；
//! - HTTP/1.x 明文请求 `Host:` 头提取与端口剥离；
//! - QUIC v1 Initial 包（RFC 9000 / RFC 9001）：通过 `ring::hkdf::HKDF_SHA256` 与
//!   `ring::aead::quic::AES_128` 真实派生 Initial 密钥、去除包头保护、AES-128-GCM 解密并从
//!   `CRYPTO` 帧中解析内嵌 TLS ClientHello SNI。

use ring::aead::quic::{HeaderProtectionKey, AES_128 as QUIC_HP_AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};

/// RFC 9001 §5.2 QUIC v1 Initial Salt。
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V1_VERSION: u32 = 0x0000_0001;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffedHost {
    TlsSni(String),
    HttpHost(String),
    QuicSni(String),
}

impl SniffedHost {
    pub fn host(&self) -> &str {
        match self {
            Self::TlsSni(h) | Self::HttpHost(h) | Self::QuicSni(h) => h,
        }
    }
}

/// 统一 TCP 首包嗅探入口：优先尝试 TLS ClientHello SNI，其次尝试 HTTP/1.x Host。
pub fn sniff_tcp(first_packet: &[u8]) -> Option<SniffedHost> {
    if let Some(sni) = sniff_tls_client_hello(first_packet) {
        return Some(SniffedHost::TlsSni(sni));
    }
    if let Some(host) = sniff_http_host(first_packet) {
        return Some(SniffedHost::HttpHost(host));
    }
    None
}

/// 统一 UDP 首包嗅探入口：解析 RFC 9001 QUIC v1 Initial 包中的 TLS ClientHello SNI。
pub fn sniff_udp(first_datagram: &[u8]) -> Option<SniffedHost> {
    sniff_quic_initial_sni(first_datagram).map(SniffedHost::QuicSni)
}

/// 从 TLS Record + ClientHello 提取 SNI（RFC 6066）。
pub fn sniff_tls_client_hello(buf: &[u8]) -> Option<String> {
    // TLS Record Header: ContentType(22=Handshake), Version(0x03 0x00..0x04), Length(u16)
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload = buf.get(5..5 + rec_len.min(buf.len() - 5))?;
    parse_client_hello_handshake(payload)
}

/// 直接解析 TLS Handshake `ClientHello` 消息（同时供 TLS Record 与 QUIC CRYPTO 帧复用）。
pub fn parse_client_hello_handshake(hs: &[u8]) -> Option<String> {
    // HandshakeType(1=ClientHello) + Length(3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = hs.get(4..4 + hs_len.min(hs.len() - 4))?;

    // legacy_version(2) + random(32)
    let mut off = 34usize;
    if off >= body.len() {
        return None;
    }
    // session_id
    let sid_len = *body.get(off)? as usize;
    off += 1 + sid_len;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]) as usize;
    off += 2 + cs_len;
    // compression_methods
    let comp_len = *body.get(off)? as usize;
    off += 1 + comp_len;
    // extensions_length
    let ext_total = u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(body.len());

    while off + 4 <= ext_end {
        let ext_ty = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + ext_len > ext_end {
            break;
        }
        if ext_ty == 0x0000 {
            // server_name list: list_len(2) + name_type(1=host_name:0) + name_len(2) + host
            let ext = &body[off..off + ext_len];
            if ext.len() >= 5 {
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let mut eoff = 2usize;
                let lend = (2 + list_len).min(ext.len());
                while eoff + 3 <= lend {
                    let name_ty = ext[eoff];
                    let nlen = u16::from_be_bytes([ext[eoff + 1], ext[eoff + 2]]) as usize;
                    eoff += 3;
                    if eoff + nlen > lend {
                        break;
                    }
                    if name_ty == 0 {
                        let s = core::str::from_utf8(&ext[eoff..eoff + nlen]).ok()?;
                        return normalize_host(s);
                    }
                    eoff += nlen;
                }
            }
        }
        off += ext_len;
    }
    None
}

/// 从 HTTP/1.x 首包中提取 `Host:` 头。
pub fn sniff_http_host(buf: &[u8]) -> Option<String> {
    let methods: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
        b"CONNECT ",
    ];
    if !methods.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let slice = &buf[..buf.len().min(4096)];
    let text = core::str::from_utf8(slice).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                return normalize_host(v.trim());
            }
        }
    }
    None
}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host_only = if let Some(bracketed) = trimmed.strip_prefix('[') {
        bracketed.split(']').next()?
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    let clean = host_only.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return None;
    }
    Some(clean)
}

// ============================================================================
// RFC 9001 QUIC v1 Initial 解密与 SNI 提取（+ 构造辅助供单测构造真实加密 Initial 包）
// ============================================================================

struct FixedLen(usize);
impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(secret: &ring::hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    let info_slice: [&[u8]; 1] = [info.as_slice()];
    let okm = secret.expand(&info_slice, FixedLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn derive_quic_v1_client_initial_keys(dcid: &[u8]) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let salt = Salt::new(HKDF_SHA256, &QUIC_V1_INITIAL_SALT);
    let initial_secret = salt.extract(dcid);

    let mut client_secret_bytes = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_secret_bytes)?;
    let client_prk = ring::hkdf::Prk::new_less_safe(HKDF_SHA256, &client_secret_bytes);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, b"quic key", &mut key)?;
    hkdf_expand_label(&client_prk, b"quic iv", &mut iv)?;
    hkdf_expand_label(&client_prk, b"quic hp", &mut hp)?;
    Some((key, iv, hp))
}

fn read_quic_varint(buf: &[u8], off: &mut usize) -> Option<u64> {
    let first = *buf.get(*off)?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if *off + len > buf.len() {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | (buf[*off + i] as u64);
    }
    *off += len;
    Some(val)
}

/// 从真实加密的 QUIC v1 Initial UDP 数据报中提取 TLS ClientHello SNI（RFC 9000 / 9001）。
pub fn sniff_quic_initial_sni(datagram: &[u8]) -> Option<String> {
    // Long Header(0x80) | Fixed(0x40) | PacketType=Initial(0x00)
    if datagram.len() < 16 || (datagram[0] & 0xf0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    if version != QUIC_V1_VERSION {
        return None;
    }
    let mut off = 5usize;
    let dcid_len = *datagram.get(off)? as usize;
    off += 1;
    let dcid = datagram.get(off..off + dcid_len)?;
    off += dcid_len;
    let scid_len = *datagram.get(off)? as usize;
    off += 1 + scid_len;
    let token_len = read_quic_varint(datagram, &mut off)? as usize;
    off += token_len;
    let pkt_len = read_quic_varint(datagram, &mut off)? as usize;
    let pn_offset = off;
    if pn_offset + pkt_len > datagram.len() || pkt_len < 20 {
        return None;
    }

    let (key, iv, hp_key_bytes) = derive_quic_v1_client_initial_keys(dcid)?;

    // Header Protection 样本起点 = pn_offset + 4（RFC 9001 §5.4.2）
    let sample = datagram.get(pn_offset + 4..pn_offset + 20)?;
    let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &hp_key_bytes).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let first_byte = datagram[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_byte & 0x03) as usize) + 1;
    if pn_offset + pn_len + 16 > datagram.len() {
        return None;
    }

    let mut aad = datagram[..pn_offset + pn_len].to_vec();
    aad[0] = first_byte;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = datagram[pn_offset + i] ^ mask[1 + i];
        aad[pn_offset + i] = b;
        pn = (pn << 8) | (b as u64);
    }

    let mut nonce_bytes = iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let aead = LessSafeKey::new(unbound);
    let mut ciphertext = datagram[pn_offset + pn_len..pn_offset + pkt_len].to_vec();
    let pt = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut ciphertext,
        )
        .ok()?;

    // 扫描解密后的 QUIC 帧，提取 CRYPTO 帧（type=0x06）中的 ClientHello。
    let mut foff = 0usize;
    while foff < pt.len() {
        let fty = pt[foff];
        foff += 1;
        match fty {
            0x00 | 0x01 => continue, // PADDING / PING
            0x06 => {
                // CRYPTO frame: offset(varint) + length(varint) + data
                let _crypto_off = read_quic_varint(pt, &mut foff)?;
                let crypto_len = read_quic_varint(pt, &mut foff)? as usize;
                let data = pt.get(foff..foff + crypto_len)?;
                if let Some(sni) = parse_client_hello_handshake(data) {
                    return Some(sni);
                }
                foff += crypto_len;
            }
            _ => break,
        }
    }
    None
}

/// 构造真实 RFC 9001 加密的 QUIC v1 Initial 包（供单测与仿真生成测试向量）。
pub fn build_quic_v1_initial_packet(dcid: &[u8], client_hello_hs: &[u8]) -> Option<Vec<u8>> {
    let (key, iv, hp_key_bytes) = derive_quic_v1_client_initial_keys(dcid)?;

    // 构造 CRYPTO 帧（offset=0, len=client_hello_hs.len()）+ PADDING 至至少 32B 保证样本完整
    let mut plaintext = Vec::with_capacity(16 + client_hello_hs.len());
    plaintext.push(0x06); // CRYPTO
    plaintext.push(0x00); // offset = 0
    let clen = client_hello_hs.len();
    if clen < 64 {
        plaintext.push(clen as u8);
    } else if clen < 16384 {
        let v = (clen as u16) | 0x4000;
        plaintext.extend_from_slice(&v.to_be_bytes());
    } else {
        return None;
    }
    plaintext.extend_from_slice(client_hello_hs);
    while plaintext.len() < 32 {
        plaintext.push(0x00);
    }

    let pn: u32 = 1;
    let pn_bytes = pn.to_be_bytes(); // 4-byte PN => first_byte low 2 bits = 0b11
    let first_byte: u8 = 0xc3;
    let pkt_len = pn_bytes.len() + plaintext.len() + 16;

    let mut header = Vec::new();
    header.push(first_byte);
    header.extend_from_slice(&QUIC_V1_VERSION.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // scid len = 0
    header.push(0); // token len = 0
    let len_v = (pkt_len as u16) | 0x4000;
    header.extend_from_slice(&len_v.to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);

    let mut nonce_bytes = iv;
    let pn_be = (pn as u64).to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }
    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let aead = LessSafeKey::new(unbound);
    let tag = aead
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(header.as_slice()),
            &mut plaintext,
        )
        .ok()?;

    let mut pkt = header;
    pkt.extend_from_slice(&plaintext);
    pkt.extend_from_slice(tag.as_ref());

    // 应用 RFC 9001 Header Protection
    let sample: [u8; 16] = pkt[pn_offset + 4..pn_offset + 20].try_into().ok()?;
    let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &hp_key_bytes).ok()?;
    let mask = hp_key.new_mask(&sample).ok()?;
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
    Some(pkt)
}
