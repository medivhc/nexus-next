//! 网页服务里的 WebSocket（M13.1，R114）：服务的页面要连回它自己的服务时，由登录的页面（网页节点核心）
//! 经 Nexus 接到服务、完成握手、收发帧。帧的拼装与解析在 `nexus_net_core::ws`。
//! 功能点见 docs/feature-points/M13.1.md。

use crate::http::{get, hop_by_hop, invalid, parse_head};
use crate::node::WebNode;
use crate::unreachable;
use n0_future::time::{timeout, Duration};
use nexus_fabric::{Connection, Transport};
use nexus_net_core::ws::{self, CloseFrame, Decoder, Message};
use nexus_wire::{ErrorCode, WireError};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 页面先关闭以后，最多等服务回应关闭这么久。
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// 一条数据消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

/// 页面要做的事。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsInput {
    Send(WsMessage),
    /// 关闭：关闭码（1000 或 3000–4999，别的当 1000）和原因。
    Close(u16, String),
}

/// 页面一侧：显示收到的消息，交出要发的。
pub trait WebSocketUi {
    fn message(&mut self, msg: WsMessage);
    /// 等待页面的下一件事。必须可以安全地取消（放进 `select!`）。
    fn event(&mut self) -> impl Future<Output = WsInput>;
}

/// 连接怎么结束的（同浏览器 `CloseEvent` 的 `code`、`reason`、`wasClean`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsClosed {
    pub code: u16,
    pub reason: String,
    pub clean: bool,
}

/// 拼握手的请求：`Host: localhost`；逐跳的头、`Origin`、`Sec-WebSocket-*` 去掉。
pub fn encode_upgrade(path: &str, headers: &[(String, String)], protocols: &[String], key: &str) -> Result<Vec<u8>, WireError> {
    let token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(invalid(format!("WebSocket 路径不合法：{path:?}")));
    }
    let mut out = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n");
    if !protocols.is_empty() {
        if !protocols.iter().all(|p| token(p)) {
            return Err(invalid(format!("WebSocket 子协议不合法：{protocols:?}")));
        }
        out.push_str(&format!("Sec-WebSocket-Protocol: {}\r\n", protocols.join(", ")));
    }
    for (k, v) in headers {
        if !token(k) || v.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(invalid(format!("请求头不合法：{k:?}")));
        }
        let lower = k.to_ascii_lowercase();
        if !hop_by_hop(k) && lower != "origin" && !lower.starts_with("sec-websocket-") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}

/// 检查握手的回应：返回服务选中的子协议（没选时为空）。
pub fn check_upgrade(status: u16, reason: &str, headers: &[(String, String)], key: &str, protocols: &[String]) -> Result<String, String> {
    if status != 101 {
        return Err(format!("服务没有接受 WebSocket（回应 {status} {reason}）"));
    }
    let has = |k: &str, want: &str| get(headers, k).is_some_and(|v| v.to_ascii_lowercase().split(',').any(|p| p.trim() == want));
    if !has("upgrade", "websocket") || !has("connection", "upgrade") {
        return Err("服务的 101 回应里没有 Upgrade: websocket".into());
    }
    if get(headers, "sec-websocket-accept") != Some(ws::accept_key(key).as_str()) {
        return Err("服务回应的 Sec-WebSocket-Accept 不对".into());
    }
    if get(headers, "sec-websocket-extensions").is_some_and(|e| !e.trim().is_empty()) {
        return Err("服务启用了没有请求过的扩展".into());
    }
    let chosen = get(headers, "sec-websocket-protocol").unwrap_or_default().trim().to_string();
    if !chosen.is_empty() && !protocols.contains(&chosen) {
        return Err(format!("服务选了没有请求过的子协议 {chosen:?}"));
    }
    Ok(chosen)
}

/// 一个打开了的 WebSocket。用 [`WebSocketConn::run`] 收发，直到关闭。
pub struct WebSocketConn<C: Connection> {
    _conn: C,
    stream: C::Stream,
    decoder: Decoder,
    /// 服务选中的子协议（没选时为空）。
    pub protocol: String,
    seed: [u8; 16],
    frames: u64,
}

impl<C: Connection> WebSocketConn<C> {
    async fn send(&mut self, msg: &Message) -> std::io::Result<()> {
        let mask = ws::mask_for(&self.seed, self.frames);
        self.frames += 1;
        self.stream.write_all(&ws::encode(msg, Some(mask))).await
    }

    async fn fail(&mut self, code: u16, reason: String) -> WsClosed {
        let _ = self.send(&Message::Close(Some(CloseFrame { code, reason: reason.clone() }))).await;
        let _ = self.stream.shutdown().await;
        WsClosed { code, reason, clean: false }
    }

    /// 收发消息，直到一方关闭或连接断开。
    pub async fn run(mut self, ui: &mut impl WebSocketUi) -> WsClosed {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            loop {
                match self.decoder.next_message() {
                    Ok(None) => break,
                    Ok(Some(Message::Text(t))) => ui.message(WsMessage::Text(t)),
                    Ok(Some(Message::Binary(b))) => ui.message(WsMessage::Binary(b)),
                    Ok(Some(Message::Ping(p))) => {
                        if self.send(&Message::Pong(p)).await.is_err() {
                            return abnormal();
                        }
                    }
                    Ok(Some(Message::Pong(_))) => {}
                    Ok(Some(Message::Close(c))) => {
                        // 服务先关闭：回应同样的关闭码。
                        let _ = self.send(&Message::Close(c.clone())).await;
                        let _ = self.stream.shutdown().await;
                        return match c {
                            Some(c) => WsClosed { code: c.code, reason: c.reason, clean: true },
                            None => WsClosed { code: ws::CLOSE_NO_STATUS, reason: String::new(), clean: true },
                        };
                    }
                    Err(e) => return self.fail(e.close_code(), e.to_string()).await,
                }
            }
            tokio::select! {
                n = self.stream.read(&mut buf) => match n {
                    Ok(0) | Err(_) => return abnormal(),
                    Ok(n) => self.decoder.feed(&buf[..n]),
                },
                input = ui.event() => match input {
                    WsInput::Send(m) => {
                        let msg = match m { WsMessage::Text(t) => Message::Text(t), WsMessage::Binary(b) => Message::Binary(b) };
                        if self.send(&msg).await.is_err() {
                            return abnormal();
                        }
                    }
                    WsInput::Close(code, reason) => return self.close(code, reason).await,
                },
            }
        }
    }

    /// 页面先关闭：发关闭帧，等服务回应。
    async fn close(mut self, code: u16, reason: String) -> WsClosed {
        let code = if code == ws::CLOSE_NORMAL || code == ws::CLOSE_GOING_AWAY || (3000..=4999).contains(&code) { code } else { ws::CLOSE_NORMAL };
        if self.send(&Message::Close(Some(CloseFrame { code, reason: reason.clone() }))).await.is_err() {
            return abnormal();
        }
        let mut buf = vec![0u8; 64 * 1024];
        let wait = async {
            loop {
                match self.decoder.next_message() {
                    Ok(Some(Message::Close(c))) => return Some(c),
                    Ok(Some(_)) => continue,
                    Ok(None) => {}
                    Err(_) => return None,
                }
                match self.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => self.decoder.feed(&buf[..n]),
                }
            }
        };
        let reply = timeout(CLOSE_WAIT, wait).await;
        let _ = self.stream.shutdown().await;
        match reply {
            Ok(Some(c)) => {
                let (code, reason) = c.map_or((code, reason), |c| (c.code, c.reason));
                WsClosed { code, reason, clean: true }
            }
            _ => abnormal(),
        }
    }
}

fn abnormal() -> WsClosed {
    WsClosed { code: ws::CLOSE_ABNORMAL, reason: String::new(), clean: false }
}

impl<T: Transport> WebNode<T> {
    /// 经 Nexus 打开设备上网页服务的一个 WebSocket（R114）。`seed` 是页面给的 16 字节随机数：握手的 Key 和帧的掩码由它派生。
    pub async fn websocket(
        &self,
        device: &str,
        service: &str,
        path: &str,
        headers: &[(String, String)],
        protocols: &[String],
        seed: [u8; 16],
    ) -> Result<WebSocketConn<T::Conn>, WireError> {
        let key = ws::client_key(&seed);
        let request = encode_upgrade(path, headers, protocols, &key)?;
        self.check_web_service(device, service).await?;
        let (conn, mut stream) = self.svc_stream(device, service).await?;
        stream.write_all(&request).await.map_err(unreachable)?;
        let what = format!("{device}/{service}");
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        let (status, reason, resp_headers, start) = loop {
            match parse_head(&buf) {
                Ok(Some(head)) => break head,
                Ok(None) => {}
                Err(m) => return Err(WireError::new(ErrorCode::InvalidState, format!("{what}：{m}"))),
            }
            let n = stream.read(&mut chunk).await.map_err(unreachable)?;
            if n == 0 {
                return Err(WireError::new(ErrorCode::Unreachable, format!("{what}：握手还没完成连接就结束了")));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let protocol = check_upgrade(status, &reason, &resp_headers, &key, protocols).map_err(|m| WireError::new(ErrorCode::InvalidState, format!("{what}：{m}")))?;
        let mut decoder = Decoder::client();
        decoder.feed(&buf[start..]);
        Ok(WebSocketConn { _conn: conn, stream, decoder, protocol, seed, frames: 0 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn upgrade_request_drops_origin_and_hop_by_hop_headers() {
        let headers = h(&[("Cookie", "a=b"), ("Origin", "https://bewith.link"), ("Connection", "keep-alive"), ("Sec-WebSocket-Extensions", "permessage-deflate"), ("User-Agent", "x")]);
        let r = String::from_utf8(encode_upgrade("/chat?room=1", &headers, &["chat".into(), "superchat".into()], "KEY").unwrap()).unwrap();
        assert_eq!(
            r,
            "GET /chat?room=1 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: KEY\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, superchat\r\nCookie: a=b\r\nUser-Agent: x\r\n\r\n"
        );
        assert!(encode_upgrade("no-slash", &[], &[], "K").is_err());
        assert!(encode_upgrade("/", &[], &["bad proto".into()], "K").is_err());
        assert!(encode_upgrade("/", &h(&[("X", "a\r\nEvil: 1")]), &[], "K").is_err());
    }

    #[test]
    fn upgrade_response_is_checked() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let ok = |extra: &[(&str, &str)]| {
            let mut v = h(&[("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")]);
            v.extend(h(extra));
            v
        };
        let protos = vec!["chat".to_string()];
        assert_eq!(check_upgrade(101, "", &ok(&[]), key, &protos).unwrap(), "");
        assert_eq!(check_upgrade(101, "", &ok(&[("Sec-WebSocket-Protocol", "chat")]), key, &protos).unwrap(), "chat");
        assert!(check_upgrade(101, "", &ok(&[("Sec-WebSocket-Protocol", "other")]), key, &protos).unwrap_err().contains("other"));
        assert!(check_upgrade(101, "", &ok(&[("Sec-WebSocket-Extensions", "permessage-deflate")]), key, &protos).is_err());
        assert!(check_upgrade(200, "OK", &ok(&[]), key, &protos).unwrap_err().contains("200"));
        assert!(check_upgrade(101, "", &h(&[("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", "wrong")]), key, &protos).is_err());
        assert!(check_upgrade(101, "", &h(&[("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")]), key, &protos).is_err());
    }
}
