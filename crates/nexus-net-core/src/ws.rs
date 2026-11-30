//! WebSocket（RFC 6455）的纯逻辑：握手的 Key / Accept、帧的拼装与解析、测试用的服务端（M13.1，R114）。
//!
//! 网页节点核心用它在登录的页面里替网页服务的页面说 WebSocket：页面只交给它要发的消息，取走收到的消息。
//! 不协商扩展（不压缩）。功能点见 docs/feature-points/M13.1.md。

use sha1::{Digest, Sha1};

/// 单条消息（拼好分片以后）最多多大。
pub const MAX_MESSAGE: usize = 64 << 20;
/// 握手用的固定 GUID（RFC 6455 第 1.3 节）。
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONT: u8 = 0;
const OP_TEXT: u8 = 1;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

/// 关闭码：正常关闭。
pub const CLOSE_NORMAL: u16 = 1000;
/// 关闭码：离开（页面关闭）。
pub const CLOSE_GOING_AWAY: u16 = 1001;
/// 关闭码：协议错误。
pub const CLOSE_PROTOCOL: u16 = 1002;
/// 关闭码：收到的关闭帧没有关闭码（只在本地报告，不发出）。
pub const CLOSE_NO_STATUS: u16 = 1005;
/// 关闭码：连接断了而没有关闭握手（只在本地报告，不发出）。
pub const CLOSE_ABNORMAL: u16 = 1006;
/// 关闭码：文字消息不是 UTF-8。
pub const CLOSE_BAD_DATA: u16 = 1007;
/// 关闭码：违反策略（例如不认得的令牌）。
pub const CLOSE_POLICY: u16 = 1008;
/// 关闭码：消息太大。
pub const CLOSE_TOO_BIG: u16 = 1009;

/// 标准的 base64（带填充）。
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// 客户端握手的 `Sec-WebSocket-Key`：16 字节随机数的 base64。
pub fn client_key(nonce: &[u8; 16]) -> String {
    base64(nonce)
}

/// 服务端对这个 Key 应当回的 `Sec-WebSocket-Accept`。
pub fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.trim().as_bytes());
    h.update(GUID.as_bytes());
    base64(&h.finalize())
}

/// 第 `n` 个帧的掩码：由页面给的随机种子派生，服务（和路上的任何东西）猜不到。
pub fn mask_for(seed: &[u8; 16], n: u64) -> [u8; 4] {
    let mut h = Sha1::new();
    h.update(seed);
    h.update(n.to_le_bytes());
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// 关闭帧里的内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseFrame {
    pub code: u16,
    pub reason: String,
}

/// 一条消息（数据消息拼好了分片）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    /// 没有关闭码时为 `None`。
    Close(Option<CloseFrame>),
}

/// 对方发来的东西不合规：按它的关闭码关闭连接。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsError {
    Protocol(String),
    BadUtf8,
    TooBig,
}

impl WsError {
    pub fn close_code(&self) -> u16 {
        match self {
            WsError::Protocol(_) => CLOSE_PROTOCOL,
            WsError::BadUtf8 => CLOSE_BAD_DATA,
            WsError::TooBig => CLOSE_TOO_BIG,
        }
    }
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::Protocol(m) => write!(f, "WebSocket 协议错误：{m}"),
            WsError::BadUtf8 => write!(f, "WebSocket 文字消息不是 UTF-8"),
            WsError::TooBig => write!(f, "WebSocket 消息超过 {} MiB", MAX_MESSAGE >> 20),
        }
    }
}

/// 关闭码能不能出现在关闭帧里（RFC 6455 第 7.4 节）。
pub fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// 拼一个帧。客户端发出的帧要有掩码，服务端的不许有。
pub fn encode_frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(if fin { 0x80 } else { 0 } | (opcode & 0x0f));
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= 0xffff => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(k) => {
            out.extend_from_slice(&k);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// 把一条消息拼成一个帧（不分片）。
pub fn encode(msg: &Message, mask: Option<[u8; 4]>) -> Vec<u8> {
    match msg {
        Message::Text(t) => encode_frame(true, OP_TEXT, t.as_bytes(), mask),
        Message::Binary(b) => encode_frame(true, OP_BINARY, b, mask),
        Message::Ping(p) => encode_frame(true, OP_PING, &p[..p.len().min(125)], mask),
        Message::Pong(p) => encode_frame(true, OP_PONG, &p[..p.len().min(125)], mask),
        Message::Close(None) => encode_frame(true, OP_CLOSE, &[], mask),
        Message::Close(Some(c)) => {
            let mut p = c.code.to_be_bytes().to_vec();
            // 控制帧最多 125 字节：原因截断在字符边界上。
            let mut reason = c.reason.as_str();
            while reason.len() > 123 {
                let mut end = 123;
                while !reason.is_char_boundary(end) {
                    end -= 1;
                }
                reason = &reason[..end];
            }
            p.extend_from_slice(reason.as_bytes());
            encode_frame(true, OP_CLOSE, &p, mask)
        }
    }
}

/// 逐段喂入收到的字节，取出完整的消息。
pub struct Decoder {
    buf: Vec<u8>,
    /// 正在拼的分片消息：类型和已收到的内容。
    partial: Option<(u8, Vec<u8>)>,
    /// 对方的帧必须有掩码（服务端解析客户端的帧）。
    masked: bool,
    max: usize,
}

impl Decoder {
    /// 客户端用：解析服务端的帧（不许有掩码）。
    pub fn client() -> Self {
        Self { buf: Vec::new(), partial: None, masked: false, max: MAX_MESSAGE }
    }

    /// 服务端用：解析客户端的帧（必须有掩码）。
    pub fn server() -> Self {
        Self { masked: true, ..Self::client() }
    }

    /// 单条消息的上限（测试用）。
    pub fn with_max(mut self, max: usize) -> Self {
        self.max = max;
        self
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// 下一条完整的消息；还要更多字节时为 `None`。出错以后不应再用。
    pub fn next_message(&mut self) -> Result<Option<Message>, WsError> {
        loop {
            let Some((fin, opcode, start, len, mask)) = self.header()? else { return Ok(None) };
            let control = opcode >= 8;
            if !control && self.partial.as_ref().map_or(0, |(_, p)| p.len()) + len > self.max {
                return Err(WsError::TooBig);
            }
            if self.buf.len() < start + len {
                return Ok(None);
            }
            let mut payload: Vec<u8> = self.buf[start..start + len].to_vec();
            self.buf.drain(..start + len);
            if let Some(k) = mask {
                payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= k[i % 4]);
            }
            if control {
                return control_message(opcode, payload).map(Some);
            }
            let (kind, data) = match (opcode, self.partial.take()) {
                (OP_CONT, Some((kind, mut so_far))) => {
                    so_far.extend_from_slice(&payload);
                    (kind, so_far)
                }
                (OP_CONT, None) => return Err(WsError::Protocol("没有开头的续片".into())),
                (_, Some(_)) => return Err(WsError::Protocol("分片的消息还没结束就来了新消息".into())),
                (kind, None) => (kind, payload),
            };
            if !fin {
                self.partial = Some((kind, data));
                continue;
            }
            return match kind {
                OP_TEXT => String::from_utf8(data).map(|t| Some(Message::Text(t))).map_err(|_| WsError::BadUtf8),
                _ => Ok(Some(Message::Binary(data))),
            };
        }
    }

    /// 帧头：结束位、类型、正文从哪里开始、正文长度、掩码。还不完整时为 `None`。
    #[allow(clippy::type_complexity)]
    fn header(&self) -> Result<Option<(bool, u8, usize, usize, Option<[u8; 4]>)>, WsError> {
        let b = &self.buf;
        if b.len() < 2 {
            return Ok(None);
        }
        if b[0] & 0x70 != 0 {
            return Err(WsError::Protocol("没有协商过扩展，保留位却不是 0".into()));
        }
        let (fin, opcode) = (b[0] & 0x80 != 0, b[0] & 0x0f);
        if !matches!(opcode, OP_CONT | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG) {
            return Err(WsError::Protocol(format!("不认识的帧类型 {opcode}")));
        }
        let masked = b[1] & 0x80 != 0;
        if masked != self.masked {
            return Err(WsError::Protocol(if self.masked { "客户端的帧没有掩码" } else { "服务端的帧不应有掩码" }.into()));
        }
        let (len, mut at) = match b[1] & 0x7f {
            126 if b.len() < 4 => return Ok(None),
            126 => (u16::from_be_bytes([b[2], b[3]]) as u64, 4),
            127 if b.len() < 10 => return Ok(None),
            127 => (u64::from_be_bytes(b[2..10].try_into().expect("8 字节")), 10),
            n => (n as u64, 2),
        };
        if opcode >= 8 && (!fin || len > 125) {
            return Err(WsError::Protocol("控制帧不能分片，也不能超过 125 字节".into()));
        }
        if len > self.max as u64 {
            return Err(WsError::TooBig);
        }
        let mask = if masked {
            if b.len() < at + 4 {
                return Ok(None);
            }
            at += 4;
            Some([b[at - 4], b[at - 3], b[at - 2], b[at - 1]])
        } else {
            None
        };
        Ok(Some((fin, opcode, at, len as usize, mask)))
    }
}

fn control_message(opcode: u8, payload: Vec<u8>) -> Result<Message, WsError> {
    Ok(match opcode {
        OP_PING => Message::Ping(payload),
        OP_PONG => Message::Pong(payload),
        _ => match payload.len() {
            0 => Message::Close(None),
            1 => return Err(WsError::Protocol("关闭帧只有 1 个字节".into())),
            _ => {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                if !valid_close_code(code) {
                    return Err(WsError::Protocol(format!("关闭码 {code} 不能出现在关闭帧里")));
                }
                let reason = String::from_utf8(payload[2..].to_vec()).map_err(|_| WsError::BadUtf8)?;
                Message::Close(Some(CloseFrame { code, reason }))
            }
        },
    })
}

/// 测试用的 WebSocket 服务端（R114 的验收场景和仿真里的服务用它）。
///
/// 握手后先发文字 `hello <路径> cookie=<Cookie> origin=<Origin>`（没有的头写 `-`）；原样送回文字和二进制，
/// 超过 64 KiB 的分成两片送回；收到 `ping-me` 先发一个 Ping，收到对应的 Pong 后发 `pong ok`；
/// 收到 `close-me` 以 4000 `bye` 关闭。子协议：页面请求了 `chat` 就选它。不是 WebSocket 握手时回应 400。
pub struct TestServer {
    head: Vec<u8>,
    open: bool,
    decoder: Decoder,
    /// 已经发出或回应了关闭：之后不再发任何东西，连接可以关了。
    pub finished: bool,
    /// 页面的关闭帧（页面先关闭时）。
    pub client_close: Option<Option<CloseFrame>>,
}

impl Default for TestServer {
    fn default() -> Self {
        Self::new()
    }
}

impl TestServer {
    pub fn new() -> Self {
        Self { head: Vec::new(), open: false, decoder: Decoder::server(), finished: false, client_close: None }
    }

    /// 喂入收到的字节，返回要发出去的字节。
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        if self.finished {
            return Vec::new();
        }
        let mut out = Vec::new();
        if !self.open {
            self.head.extend_from_slice(data);
            let Some(end) = self.head.windows(4).position(|w| w == b"\r\n\r\n") else { return out };
            let rest = self.head.split_off(end + 4);
            match self.handshake() {
                Some(reply) => {
                    out.extend(reply);
                    self.open = true;
                    self.decoder.feed(&rest);
                }
                None => {
                    self.finished = true;
                    return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
                }
            }
        } else {
            self.decoder.feed(data);
        }
        loop {
            let msg = match self.decoder.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => return out,
                Err(e) => {
                    out.extend(encode(&Message::Close(Some(CloseFrame { code: e.close_code(), reason: e.to_string() })), None));
                    self.finished = true;
                    return out;
                }
            };
            match msg {
                Message::Text(t) if t == "ping-me" => out.extend(encode(&Message::Ping(b"probe".to_vec()), None)),
                Message::Pong(p) if p == b"probe" => out.extend(encode(&Message::Text("pong ok".into()), None)),
                Message::Text(t) if t == "close-me" => {
                    out.extend(encode(&Message::Close(Some(CloseFrame { code: 4000, reason: "bye".into() })), None));
                    self.finished = true;
                    return out;
                }
                Message::Text(t) => out.extend(encode(&Message::Text(t), None)),
                Message::Binary(b) if b.len() > 64 * 1024 => {
                    let (a, rest) = b.split_at(b.len() / 2);
                    out.extend(encode_frame(false, OP_BINARY, a, None));
                    out.extend(encode_frame(true, OP_CONT, rest, None));
                }
                Message::Binary(b) => out.extend(encode(&Message::Binary(b), None)),
                Message::Ping(p) => out.extend(encode(&Message::Pong(p), None)),
                Message::Pong(_) => {}
                Message::Close(c) => {
                    out.extend(encode(&Message::Close(c.clone()), None));
                    self.client_close = Some(c);
                    self.finished = true;
                    return out;
                }
            }
        }
    }

    fn handshake(&self) -> Option<Vec<u8>> {
        let head = std::str::from_utf8(&self.head).ok()?;
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let (method, path) = (first.next()?, first.next()?);
        let mut h = std::collections::BTreeMap::new();
        for l in lines.filter(|l| !l.is_empty()) {
            let (k, v) = l.split_once(':')?;
            h.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        let has = |k: &str, want: &str| h.get(k).is_some_and(|v| v.to_ascii_lowercase().split(',').any(|p| p.trim() == want));
        if method != "GET" || !has("upgrade", "websocket") || !has("connection", "upgrade") || h.get("sec-websocket-version").map(String::as_str) != Some("13") {
            return None;
        }
        let key = h.get("sec-websocket-key")?;
        let mut reply = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n", accept_key(key));
        if has("sec-websocket-protocol", "chat") {
            reply.push_str("Sec-WebSocket-Protocol: chat\r\n");
        }
        reply.push_str("\r\n");
        let field = |k: &str| h.get(k).cloned().unwrap_or_else(|| "-".into());
        let hello = format!("hello {path} cookie={} origin={}", field("cookie"), field("origin"));
        let mut out = reply.into_bytes();
        out.extend(encode(&Message::Text(hello), None));
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_keys_follow_the_rfc() {
        // RFC 6455 第 1.3 节的例子。
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(client_key(b"the sample nonce"), "dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_ne!(mask_for(&[1; 16], 0), mask_for(&[1; 16], 1));
        assert_ne!(mask_for(&[1; 16], 0), mask_for(&[2; 16], 0));
    }

    #[test]
    fn frames_round_trip_byte_by_byte_at_every_length_class() {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536, 70000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let frame = encode(&Message::Binary(data.clone()), Some([1, 2, 3, 4]));
            let mut d = Decoder::server();
            for b in &frame[..frame.len() - 1] {
                d.feed(&[*b]);
                assert_eq!(d.next_message().unwrap(), None, "长度 {len}");
            }
            d.feed(&frame[frame.len() - 1..]);
            assert_eq!(d.next_message().unwrap(), Some(Message::Binary(data)), "长度 {len}");
        }
        // 客户端解析服务端（无掩码）的帧；一次喂几条。
        let mut d = Decoder::client();
        d.feed(&encode(&Message::Text("你好".into()), None));
        d.feed(&encode(&Message::Ping(b"p".to_vec()), None));
        d.feed(&encode(&Message::Close(Some(CloseFrame { code: 4000, reason: "bye".into() })), None));
        assert_eq!(d.next_message().unwrap(), Some(Message::Text("你好".into())));
        assert_eq!(d.next_message().unwrap(), Some(Message::Ping(b"p".to_vec())));
        assert_eq!(d.next_message().unwrap(), Some(Message::Close(Some(CloseFrame { code: 4000, reason: "bye".into() }))));
        assert_eq!(d.next_message().unwrap(), None);
    }

    #[test]
    fn fragments_are_joined_and_control_frames_may_interleave() {
        let mut d = Decoder::client();
        d.feed(&encode_frame(false, OP_TEXT, "你".as_bytes(), None));
        d.feed(&encode_frame(true, OP_PING, b"x", None));
        // 多字节字符跨在两片之间。
        let hao = "好".as_bytes();
        d.feed(&encode_frame(false, OP_CONT, &hao[..1], None));
        d.feed(&encode_frame(true, OP_CONT, &hao[1..], None));
        assert_eq!(d.next_message().unwrap(), Some(Message::Ping(b"x".to_vec())));
        assert_eq!(d.next_message().unwrap(), Some(Message::Text("你好".into())));
    }

    #[test]
    fn bad_frames_are_rejected_with_the_right_close_code() {
        let bad = |bytes: Vec<u8>, masked_side: bool| {
            let mut d = if masked_side { Decoder::server() } else { Decoder::client() };
            d.feed(&bytes);
            d.next_message().unwrap_err()
        };
        // 掩码方向不对
        assert_eq!(bad(encode(&Message::Text("a".into()), None), true).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode(&Message::Text("a".into()), Some([0; 4])), false).close_code(), CLOSE_PROTOCOL);
        // 保留位、未知类型、分片的控制帧、过长的控制帧、没有开头的续片、半截的分片后来了新消息
        assert_eq!(bad(vec![0xc1, 0], false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(vec![0x83, 0], false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode_frame(false, OP_PING, b"", None), false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode_frame(true, OP_PING, &[0; 126], None), false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode_frame(true, OP_CONT, b"a", None), false).close_code(), CLOSE_PROTOCOL);
        let mut two = encode_frame(false, OP_TEXT, b"a", None);
        two.extend(encode_frame(true, OP_TEXT, b"b", None));
        assert_eq!(bad(two, false).close_code(), CLOSE_PROTOCOL);
        // 关闭帧：1 字节、不许出现的关闭码、原因不是 UTF-8
        assert_eq!(bad(encode_frame(true, OP_CLOSE, &[3], None), false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode_frame(true, OP_CLOSE, &1006u16.to_be_bytes(), None), false).close_code(), CLOSE_PROTOCOL);
        assert_eq!(bad(encode_frame(true, OP_CLOSE, &[0x03, 0xe8, 0xff], None), false).close_code(), CLOSE_BAD_DATA);
        // 文字不是 UTF-8
        assert_eq!(bad(encode_frame(true, OP_TEXT, &[0xff], None), false), WsError::BadUtf8);
        // 太大：只看帧头就拒绝，不等正文；分片加起来超过也拒绝
        assert_eq!(bad(vec![0x82, 127, 0, 0, 0, 0, 0x10, 0, 0, 0], false), WsError::TooBig);
        let mut d = Decoder::client().with_max(4);
        d.feed(&encode_frame(false, OP_BINARY, b"abc", None));
        d.feed(&encode_frame(true, OP_CONT, b"de", None));
        assert_eq!(d.next_message().unwrap_err(), WsError::TooBig);
    }

    #[test]
    fn close_reasons_are_cut_to_fit_a_control_frame() {
        let long = "关".repeat(100);
        let frame = encode(&Message::Close(Some(CloseFrame { code: 1000, reason: long })), None);
        let mut d = Decoder::client();
        d.feed(&frame);
        let Some(Message::Close(Some(c))) = d.next_message().unwrap() else { panic!("应当是关闭帧") };
        assert!(c.reason.len() <= 123 && c.reason.chars().all(|ch| ch == '关'), "{}", c.reason);
    }

    fn client_frames(msgs: &[Message]) -> Vec<u8> {
        msgs.iter().enumerate().flat_map(|(i, m)| encode(m, Some(mask_for(&[7; 16], i as u64)))).collect()
    }

    #[test]
    fn test_server_handshakes_echoes_and_closes() {
        let mut s = TestServer::new();
        let req = "GET /chat?room=1 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
                   Sec-WebSocket-Protocol: superchat, chat\r\nCookie: visited=yes\r\n\r\n";
        let out = s.feed(req.as_bytes());
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 101 ") && text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "{text}");
        assert!(text.contains("Sec-WebSocket-Protocol: chat\r\n"), "{text}");
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let mut d = Decoder::client();
        d.feed(&out[end..]);
        assert_eq!(d.next_message().unwrap(), Some(Message::Text("hello /chat?room=1 cookie=visited=yes origin=-".into())));

        let big = vec![9u8; 100 * 1024];
        d.feed(&s.feed(&client_frames(&[Message::Text("hi".into()), Message::Binary(big.clone()), Message::Text("ping-me".into())])));
        assert_eq!(d.next_message().unwrap(), Some(Message::Text("hi".into())));
        assert_eq!(d.next_message().unwrap(), Some(Message::Binary(big)));
        assert_eq!(d.next_message().unwrap(), Some(Message::Ping(b"probe".to_vec())));
        d.feed(&s.feed(&client_frames(&[Message::Pong(b"probe".to_vec())])));
        assert_eq!(d.next_message().unwrap(), Some(Message::Text("pong ok".into())));
        d.feed(&s.feed(&client_frames(&[Message::Text("close-me".into())])));
        assert_eq!(d.next_message().unwrap(), Some(Message::Close(Some(CloseFrame { code: 4000, reason: "bye".into() }))));
        assert!(s.finished);

        // 不是 WebSocket 握手：400。
        let mut s = TestServer::new();
        assert!(String::from_utf8_lossy(&s.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")).starts_with("HTTP/1.1 400"));
        assert!(s.finished);
    }
}
