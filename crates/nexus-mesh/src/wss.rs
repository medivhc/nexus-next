//! WSS（TLS 1.3 + RFC 6455 WebSocket 二进制帧）443 伪装传输（R401 / F401-3）。
//!
//! 纯安全 Rust 实现标准 HTTP/1.1 WebSocket 握手（`GET /mesh-v2` + `Sec-WebSocket-Accept`）
//! 与 RFC 6455 二进制帧编解码（客户端带掩码、服务端无掩码），零额外外部 crate。

use std::io;
use std::net::SocketAddr;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, TlsStream};

use crate::tcp_tls::MAX_STREAM_FRAME_LEN;
use crate::tls::{make_client_config, ALPN_HTTP11};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

pub fn compute_ws_accept(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    let digest = hasher.finalize();
    BASE64.encode(digest)
}

/// 校验 WSS TLS SNI / HTTP `Host` 域名，防止空值或 CRLF/空白符 HTTP 头注入。
pub fn validate_wss_sni(host_sni: &str) -> io::Result<()> {
    if host_sni.is_empty()
        || host_sni.len() > 253
        || host_sni
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'/' || b == b':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid WSS SNI host",
        ));
    }
    ServerName::try_from(host_sni.to_string())
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))
}

/// 校验 WSS Upgrade 路径，要求以 `/` 开头且不含空白符或控制字符（防 HTTP 请求行注入）。
pub fn validate_wss_path(path: &str) -> io::Result<()> {
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid WSS path",
        ));
    }
    Ok(())
}

/// 发起 WSS (TLS 1.3 + ALPN `http/1.1` + RFC 6455 Upgrade) 连接。
pub async fn connect_wss(
    remote: SocketAddr,
    host_sni: &str,
    path: &str,
) -> io::Result<TlsStream<TcpStream>> {
    validate_wss_sni(host_sni)?;
    validate_wss_path(path)?;
    let tcp = TcpStream::connect(remote).await?;
    let _ = tcp.set_nodelay(true);
    let cfg = make_client_config(vec![ALPN_HTTP11.to_vec()]);
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(host_sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
    let mut stream = TlsStream::Client(connector.connect(server_name, tcp).await?);

    let mut key_raw = [0u8; 16];
    getrandom::fill(&mut key_raw).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
    let ws_key = BASE64.encode(key_raw);
    let expected_accept = compute_ws_accept(&ws_key);

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_sni}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let headers = read_http_header_block(&mut stream).await?;
    if !headers.starts_with("HTTP/1.1 101") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "websocket upgrade rejected",
        ));
    }
    let got_accept = find_header_value(&headers, "sec-websocket-accept").ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Accept")
    })?;
    if got_accept.trim() != expected_accept {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sec-WebSocket-Accept mismatch",
        ));
    }
    Ok(stream)
}

/// 在已完成 TLS 握手的流上响应 RFC 6455 服务端 WebSocket 升级。
// 注：服务端有意不校验 Upgrade 请求路径（客户端 connect 侧校验 /mesh-v2），
// 以便 443 端口对中间层伪装/代理更宽容；路径收紧属后续可选项。
pub async fn accept_wss_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<String> {
    let headers = read_http_header_block(stream).await?;
    let first_line = headers.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let ws_key = find_header_value(&headers, "sec-websocket-key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"))?;
    let accept = compute_ws_accept(ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(path)
}

/// 写入单条 RFC 6455 二进制消息帧（`client_masked=true` 时按规范生成 4 字节随机掩码）。
pub async fn write_ws_binary<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    client_masked: bool,
) -> io::Result<()> {
    if payload.len() > MAX_STREAM_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ws payload exceeds MAX_STREAM_FRAME_LEN",
        ));
    }
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | OP_BINARY); // FIN=1, opcode=Binary
    let mask_bit = if client_masked { 0x80u8 } else { 0u8 };
    let len = payload.len();
    if len <= 125 {
        header.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if client_masked {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
        header.extend_from_slice(&mask);
        writer.write_all(&header).await?;
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        writer.write_all(&masked).await?;
    } else {
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

/// 读取单条 RFC 6455 二进制帧（自动重组分片 continuation、回应 Ping、遇到 Close 返回 `UnexpectedEof`）。
pub async fn read_ws_binary<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<Vec<u8>> {
    read_ws_binary_checked(stream, None).await
}

/// 读取单条 RFC 6455 二进制帧并可选强制校验掩码方向（服务端应传 `Some(true)`，客户端应传 `Some(false)`）。
pub async fn read_ws_binary_checked<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expect_masked: Option<bool>,
) -> io::Result<Vec<u8>> {
    let mut assembled: Option<Vec<u8>> = None;
    loop {
        let mut b2 = [0u8; 2];
        stream.read_exact(&mut b2).await?;
        let fin = (b2[0] & 0x80) != 0;
        let opcode = b2[0] & 0x0f;
        let masked = (b2[1] & 0x80) != 0;
        if let Some(req) = expect_masked {
            if masked != req {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected ws mask bit for role",
                ));
            }
        }
        let len7 = (b2[1] & 0x7f) as u64;
        let len_u64 = match len7 {
            0..=125 => len7,
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await?;
                u16::from_be_bytes(ext) as u64
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await?;
                u64::from_be_bytes(ext)
            }
            _ => unreachable!(),
        };
        if len_u64 > MAX_STREAM_FRAME_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ws frame too large",
            ));
        }
        let len = len_u64 as usize;
        let mask = if masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await?;
            Some(m)
        } else {
            None
        };
        let mut data = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut data).await?;
        }
        if let Some(m) = mask {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        match opcode {
            OP_BINARY => {
                if fin {
                    if assembled.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected new binary frame during fragmentation",
                        ));
                    }
                    return Ok(data);
                }
                assembled = Some(data);
            }
            0x0 => {
                let Some(buf) = assembled.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected continuation frame",
                    ));
                };
                if buf.len().saturating_add(data.len()) > MAX_STREAM_FRAME_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reassembled ws message too large",
                    ));
                }
                buf.extend_from_slice(&data);
                if fin {
                    return Ok(assembled.take().unwrap_or_default());
                }
            }
            OP_PING => {
                // 回应 Pong（无掩码）
                let mut pong = Vec::with_capacity(2 + data.len());
                pong.push(0x80 | OP_PONG);
                if data.len() <= 125 {
                    pong.push(data.len() as u8);
                    pong.extend_from_slice(&data);
                    let _ = stream.write_all(&pong).await;
                    let _ = stream.flush().await;
                }
            }
            OP_PONG => continue,
            OP_CLOSE => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "websocket closed",
                ))
            }
            _ => continue,
        }
    }
}

async fn read_http_header_block<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        reader.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 http header"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "http header exceeds 8 KiB",
    ))
}

fn find_header_value<'a>(headers: &'a str, name_lower: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name_lower) {
                return Some(v.trim());
            }
        }
    }
    None
}
