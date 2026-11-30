//! 网页里打开已发布的网页服务（M8.2，R71）：经 Nexus 连到服务，发一个 HTTP/1.1 请求，读完回应。
//! 流式回应（M13.1，R115）：头一到就返回，正文一段一段取。
//! 功能点见 docs/feature-points/M8.2.md、M13.1.md。拼装和解析是纯函数，单独测试。

use crate::node::WebNode;
use crate::unreachable;
use nexus_fabric::{read_response, write_msg, Connection, Proto, Transport};
use nexus_wire::{ErrorCode, Request, RequestHeader, Response, ServiceInfo, WireError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 回应最大多少。
pub const MAX_RESPONSE: usize = 64 << 20;

/// 一个 HTTP 请求（临时分享的访客用，M9.1）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebHttpRequest {
    pub method: String,
    /// 以 `/` 开头，含 `?` 后面的部分。
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 一个 HTTP 回应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    /// 去掉了逐跳的头（`Transfer-Encoding`、`Connection` 等）。
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 逐跳的头：只对一段连接有意义，不转发。
pub(crate) fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "te" | "trailer" | "upgrade" | "host" | "content-length"
    )
}

pub(crate) fn invalid(msg: impl Into<String>) -> WireError {
    WireError::new(ErrorCode::InvalidInput, msg)
}

/// 拼请求：`Host: localhost`、`Connection: close`，有正文时带 `Content-Length`。
pub fn encode_request(method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>, WireError> {
    let token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token(method) {
        return Err(invalid(format!("HTTP 方法不合法：{method:?}")));
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(invalid(format!("HTTP 路径不合法：{path:?}")));
    }
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        if !token(k) || v.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(invalid(format!("请求头不合法：{k:?}")));
        }
        if !hop_by_hop(k) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    Ok(out)
}

/// 回应的头：状态码、说明、头，和正文从哪里开始。
pub(crate) type Head = (u16, String, Vec<(String, String)>, usize);

/// 解析回应的头；还没到齐时为 `None`。
pub(crate) fn parse_head(buf: &[u8]) -> Result<Option<Head>, String> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > 64 * 1024 { Err("回应头太长".into()) } else { Ok(None) };
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "回应头不是 UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(format!("不是 HTTP/1.x 的回应：{status_line:?}"));
    }
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).filter(|s| (100..600).contains(s)).ok_or_else(|| format!("状态行不合法：{status_line:?}"))?;
    let reason = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or_else(|| format!("回应头不合法：{l:?}"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(Some((status, reason, headers, end + 4)))
}

pub(crate) fn get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// 分块传输的正文：完整时返回正文。
fn dechunk(mut buf: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = buf.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
        let size_line = std::str::from_utf8(&buf[..eol]).map_err(|_| "分块大小不合法".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| format!("分块大小不合法：{size_line:?}"))?;
        buf = &buf[eol + 2..];
        if size == 0 {
            // 结尾的附加头（通常没有）到空行为止。
            return Ok(buf.windows(2).position(|w| w == b"\r\n").map(|_| out));
        }
        if out.len() + size > MAX_RESPONSE {
            return Err(too_big());
        }
        if buf.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&buf[..size]);
        buf = &buf[size + 2..];
    }
}

fn too_big() -> String {
    format!("回应超过 {} MiB", MAX_RESPONSE >> 20)
}

/// 解析读到的回应。`eof`：连接已经结束。回应完整时返回它；还要再读时为 `None`。
/// 中间的 `1xx` 回应跳过。`head_only`：请求是 HEAD，回应没有正文。
pub fn parse_response(mut buf: &[u8], eof: bool, head_only: bool) -> Result<Option<HttpResponse>, String> {
    loop {
        let Some((status, reason, headers, start)) = parse_head(buf)? else {
            return if eof { Err("回应还没读完连接就结束了".into()) } else { Ok(None) };
        };
        if (100..200).contains(&status) && status != 101 {
            buf = &buf[start..];
            continue;
        }
        let rest = &buf[start..];
        let finish = |body: Vec<u8>| {
            let headers = headers.iter().filter(|(k, _)| !hop_by_hop(k)).cloned().collect();
            Some(HttpResponse { status, reason: reason.clone(), headers, body })
        };
        if head_only || status == 204 || status == 304 || status == 101 {
            return Ok(finish(Vec::new()));
        }
        if get(&headers, "transfer-encoding").is_some_and(|t| t.to_ascii_lowercase().contains("chunked")) {
            return match dechunk(rest)? {
                Some(body) => Ok(finish(body)),
                None if eof => Err("分块传输还没结束连接就结束了".into()),
                None => Ok(None),
            };
        }
        if let Some(len) = get(&headers, "content-length") {
            let len: usize = len.parse().map_err(|_| format!("Content-Length 不合法：{len:?}"))?;
            if len > MAX_RESPONSE {
                return Err(too_big());
            }
            return match rest.len() >= len {
                true => Ok(finish(rest[..len].to_vec())),
                false if eof => Err("正文还没读完连接就结束了".into()),
                false => Ok(None),
            };
        }
        // 没有长度：读到连接结束。
        if rest.len() > MAX_RESPONSE {
            return Err(too_big());
        }
        return Ok(if eof { finish(rest.to_vec()) } else { None });
    }
}

/// 在已经接到服务的流上发出请求、读完回应（网页节点和临时分享的访客共用）。
pub(crate) async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    req: &WebHttpRequest,
    what: &str,
) -> Result<HttpResponse, WireError> {
    let request = encode_request(&req.method, &req.path, &req.headers, &req.body)?;
    stream.write_all(&request).await.map_err(unreachable)?;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let head_only = req.method.eq_ignore_ascii_case("HEAD");
    loop {
        let n = stream.read(&mut chunk).await.map_err(unreachable)?;
        buf.extend_from_slice(&chunk[..n]);
        match parse_response(&buf, n == 0, head_only) {
            Ok(Some(r)) => {
                let _ = stream.shutdown().await;
                return Ok(r);
            }
            Ok(None) if buf.len() > MAX_RESPONSE + 64 * 1024 => return Err(invalid(too_big())),
            Ok(None) => {}
            Err(m) if m == too_big() => return Err(invalid(m)),
            Err(m) => return Err(WireError::new(ErrorCode::Unreachable, format!("{what} 的回应：{m}"))),
        }
    }
}

/// 流式回应的头（R115）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpHead {
    pub status: u16,
    pub reason: String,
    /// 去掉了逐跳的头。
    pub headers: Vec<(String, String)>,
}

/// 分块传输解析到哪里了。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Chunk {
    /// 等分块大小那一行。
    Size,
    /// 这一块还剩多少字节。
    Data(u64),
    /// 一块之后的换行。
    End,
    /// 最后一块之后的附加头，到空行为止。
    Trailer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    /// 还剩多少字节。
    Length(u64),
    Chunked(Chunk),
    /// 读到连接结束。
    Close,
    Done,
}

/// 流式回应的正文：逐段喂入读到的字节，得到解出的正文。没有大小上限（R115）。
#[derive(Clone, Debug)]
pub struct BodyDecoder {
    framing: Framing,
    /// 分块传输里还没解析完的一行。
    line: Vec<u8>,
}

impl BodyDecoder {
    /// 按回应的头决定正文怎么结束。`head_only`：请求是 HEAD。
    pub fn new(head_only: bool, status: u16, headers: &[(String, String)]) -> Result<Self, String> {
        let framing = if head_only || status == 204 || status == 304 || (100..200).contains(&status) {
            Framing::Done
        } else if get(headers, "transfer-encoding").is_some_and(|t| t.to_ascii_lowercase().contains("chunked")) {
            Framing::Chunked(Chunk::Size)
        } else if let Some(len) = get(headers, "content-length") {
            let len: u64 = len.parse().map_err(|_| format!("Content-Length 不合法：{len:?}"))?;
            if len == 0 { Framing::Done } else { Framing::Length(len) }
        } else {
            Framing::Close
        };
        Ok(Self { framing, line: Vec::new() })
    }

    /// 正文已经完整。
    pub fn done(&self) -> bool {
        self.framing == Framing::Done
    }

    /// 喂入读到的字节，返回解出的正文（可能是空的）。正文完整以后多出来的字节丢掉。
    pub fn feed(&mut self, mut input: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while !input.is_empty() {
            match self.framing {
                Framing::Done => break,
                Framing::Close => {
                    out.extend_from_slice(input);
                    break;
                }
                Framing::Length(left) => {
                    let n = (left as usize).min(input.len());
                    out.extend_from_slice(&input[..n]);
                    input = &input[n..];
                    self.framing = if left == n as u64 { Framing::Done } else { Framing::Length(left - n as u64) };
                }
                Framing::Chunked(Chunk::Data(left)) => {
                    let n = (left as usize).min(input.len());
                    out.extend_from_slice(&input[..n]);
                    input = &input[n..];
                    self.framing = Framing::Chunked(if left == n as u64 { Chunk::End } else { Chunk::Data(left - n as u64) });
                }
                Framing::Chunked(state) => {
                    // 按行处理：大小、块后的换行、附加头。
                    let Some(nl) = input.iter().position(|&b| b == b'\n') else {
                        self.line.extend_from_slice(input);
                        if self.line.len() > 8 * 1024 {
                            return Err("分块传输的一行太长".into());
                        }
                        break;
                    };
                    self.line.extend_from_slice(&input[..nl]);
                    input = &input[nl + 1..];
                    let line = std::mem::take(&mut self.line);
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    self.framing = match state {
                        Chunk::Size => {
                            let text = std::str::from_utf8(line).map_err(|_| "分块大小不合法".to_string())?;
                            let hex = text.split(';').next().unwrap_or_default().trim();
                            let size = u64::from_str_radix(hex, 16).map_err(|_| format!("分块大小不合法：{text:?}"))?;
                            Framing::Chunked(if size == 0 { Chunk::Trailer } else { Chunk::Data(size) })
                        }
                        Chunk::End if line.is_empty() => Framing::Chunked(Chunk::Size),
                        Chunk::End => return Err("分块后面缺少换行".into()),
                        Chunk::Trailer if line.is_empty() => Framing::Done,
                        Chunk::Trailer => Framing::Chunked(Chunk::Trailer),
                        Chunk::Data(_) => unreachable!("上面处理了"),
                    };
                }
            }
        }
        Ok(out)
    }

    /// 连接结束了：只有读到结束为止的正文，或已经完整的，才算正常结束。
    pub fn eof(&self) -> Result<(), String> {
        match self.framing {
            Framing::Done | Framing::Close => Ok(()),
            Framing::Length(_) => Err("正文还没读完连接就结束了".into()),
            Framing::Chunked(_) => Err("分块传输还没结束连接就结束了".into()),
        }
    }
}

/// 一个流式回应（R115）：头已经到了，正文用 [`WebHttpStream::next`] 一段一段取。丢掉它就关闭到服务的连接。
pub struct WebHttpStream<C: Connection> {
    pub head: HttpHead,
    _conn: C,
    stream: C::Stream,
    decoder: BodyDecoder,
    /// 和头一起读到的正文。
    first: Vec<u8>,
    what: String,
    ended: bool,
}

impl<C: Connection> WebHttpStream<C> {
    /// 下一段正文；正文结束时为 `None`。
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        if !self.first.is_empty() {
            return Ok(Some(std::mem::take(&mut self.first)));
        }
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            if self.ended || self.decoder.done() {
                if !self.ended {
                    self.ended = true;
                    let _ = self.stream.shutdown().await;
                }
                return Ok(None);
            }
            let n = self.stream.read(&mut chunk).await.map_err(unreachable)?;
            if n == 0 {
                self.ended = true;
                return match self.decoder.eof() {
                    Ok(()) => Ok(None),
                    Err(m) => Err(WireError::new(ErrorCode::Unreachable, format!("{} 的回应：{m}", self.what))),
                };
            }
            let out = self.decoder.feed(&chunk[..n]).map_err(|m| WireError::new(ErrorCode::Unreachable, format!("{} 的回应：{m}", self.what)))?;
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
    }
}

impl<T: Transport> WebNode<T> {
    /// 服务说明里的协议。记下来，同一个服务的后续请求不用再问；问不到时 `None`。
    pub(crate) async fn svc_proto(&self, device: &str, service: &str) -> Option<String> {
        let key = (device.to_string(), service.to_string());
        let known = self.svc_protos().borrow().get(&key).cloned();
        if known.is_some() {
            return known;
        }
        let list = self.services(device).await.ok()?;
        let mut protos = self.svc_protos().borrow_mut();
        for s in &list {
            protos.insert((device.to_string(), s.name.clone()), s.proto.clone());
        }
        protos.get(&key).cloned()
    }

    /// 经 Nexus 接到设备上的服务：返回连接（要一直留着）和接到服务的流。设备按授权判定。
    pub(crate) async fn svc_stream(&self, device: &str, service: &str) -> Result<(T::Conn, <T::Conn as Connection>::Stream), WireError> {
        let to = self.device(device)?;
        let conn = self.transport().connect(to, Proto::Rpc).await.map_err(unreachable)?;
        let mut stream = conn.open_bi().await.map_err(unreachable)?;
        let body_req = Request::SvcConnect { name: service.to_string() };
        write_msg(&mut stream, &RequestHeader::new(0, self.principal(), &body_req)).await.map_err(unreachable)?;
        match read_response(&mut stream).await.map_err(unreachable)? {
            Response::Ok => Ok((conn, stream)),
            Response::Error(e) => Err(e),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 设备上它能用的服务。
    pub async fn services(&self, device: &str) -> Result<Vec<ServiceInfo>, WireError> {
        match self.rpc(device, Request::SvcList).await? {
            Response::Services(list) => Ok(list),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 经 Nexus 向设备上的网页服务发一个 HTTP 请求，读完回应。不跟随跳转。
    pub async fn http(&self, device: &str, service: &str, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<HttpResponse, WireError> {
        // 先检查请求本身：不合法的不用连接。
        encode_request(method, path, headers, body)?;
        self.check_web_service(device, service).await?;
        let (_conn, mut stream) = self.svc_stream(device, service).await?;
        let req = WebHttpRequest { method: method.to_string(), path: path.to_string(), headers: headers.to_vec(), body: body.to_vec() };
        exchange(&mut stream, &req, &format!("{device}/{service}")).await
    }
}

impl<T: Transport> WebNode<T> {
    /// 经 Nexus 向设备上的网页服务发一个 HTTP 请求，回应的头一到就返回，正文由调用方一段一段取（R115）。不跟随跳转。
    pub async fn http_stream(
        &self,
        device: &str,
        service: &str,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<WebHttpStream<T::Conn>, WireError> {
        let request = encode_request(method, path, headers, body)?;
        self.check_web_service(device, service).await?;
        let (conn, mut stream) = self.svc_stream(device, service).await?;
        let what = format!("{device}/{service}");
        stream.write_all(&request).await.map_err(unreachable)?;
        let bad = |m: String| WireError::new(ErrorCode::Unreachable, format!("{what} 的回应：{m}"));
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let (status, reason, raw_headers, rest) = loop {
            match parse_head(&buf).map_err(bad)? {
                // 中间的 1xx 回应跳过。
                Some((status, _, _, start)) if (100..200).contains(&status) && status != 101 => {
                    buf.drain(..start);
                    continue;
                }
                Some((status, reason, headers, start)) => break (status, reason, headers, buf.split_off(start)),
                None => {}
            }
            let n = stream.read(&mut chunk).await.map_err(unreachable)?;
            if n == 0 {
                return Err(bad("回应还没读完连接就结束了".into()));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let mut decoder = BodyDecoder::new(method.eq_ignore_ascii_case("HEAD"), status, &raw_headers).map_err(bad)?;
        let first = decoder.feed(&rest).map_err(bad)?;
        let headers = raw_headers.into_iter().filter(|(k, _)| !hop_by_hop(k)).collect();
        Ok(WebHttpStream { head: HttpHead { status, reason, headers }, _conn: conn, stream, decoder, first, what, ended: false })
    }

    /// 只对网页服务：说明里的协议不是 http 的不发（没有授权时列表里没有它，连接时由设备判定）。
    pub(crate) async fn check_web_service(&self, device: &str, service: &str) -> Result<(), WireError> {
        match self.svc_proto(device, service).await.filter(|p| p != "http") {
            Some(p) => Err(invalid(format!("{device}/{service} 不是网页服务（协议 {p}），用 nexus connect 连接它"))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(raw: &[u8]) -> HttpResponse {
        parse_response(raw, true, false).unwrap().expect("应当完整")
    }

    #[test]
    fn request_has_host_close_and_length() {
        let h = vec![("Cookie".to_string(), "a=b".to_string()), ("Connection".to_string(), "keep-alive".to_string())];
        let r = encode_request("POST", "/f?x=1", &h, b"a=1").unwrap();
        assert_eq!(
            String::from_utf8(r).unwrap(),
            "POST /f?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: a=b\r\nContent-Length: 3\r\n\r\na=1"
        );
        assert!(encode_request("GET", "no-slash", &[], b"").is_err());
        assert!(encode_request("G T", "/", &[], b"").is_err());
        assert!(encode_request("GET", "/", &[("X".into(), "a\r\nEvil: 1".into())], b"").is_err());
    }

    #[test]
    fn content_length_chunked_and_close_delimited() {
        let r = done(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhelloEXTRA");
        assert_eq!((r.status, r.body.as_slice(), r.headers.clone()), (200, &b"hello"[..], vec![("X-A".to_string(), "1".to_string())]));
        let r = done(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n");
        assert_eq!(r.body, b"abcde");
        assert!(r.headers.is_empty());
        assert_eq!(done(b"HTTP/1.0 200 OK\r\n\r\nuntil close").body, b"until close");
        // 还没读完
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", false, false).unwrap(), None);
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", false, false).unwrap(), None);
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\n\r\npart", false, false).unwrap(), None);
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", true, false).is_err());
    }

    #[test]
    fn interim_no_body_and_bad_responses() {
        let r = done(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");
        assert_eq!((r.status, r.body.as_slice()), (201, &b"ok"[..]));
        assert_eq!(done(b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n").body, b"");
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", false, true).unwrap().unwrap().body, b"");
        assert!(parse_response(b"SSH-2.0-OpenSSH\r\n\r\n", true, false).is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n", false, false).unwrap_err().contains("MiB"));
    }

    fn decode_all(head: &str, body: &[u8], step: usize) -> Result<(Vec<u8>, bool), String> {
        let raw = format!("HTTP/1.1 200 OK\r\n{head}\r\n");
        let (status, _, headers, _) = parse_head(raw.as_bytes()).unwrap().unwrap();
        let mut d = BodyDecoder::new(false, status, &headers)?;
        let mut out = Vec::new();
        for part in body.chunks(step.max(1)) {
            out.extend(d.feed(part)?);
        }
        Ok((out, d.done()))
    }

    #[test]
    fn streamed_bodies_decode_byte_by_byte() {
        let chunked = b"3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\nX-T: 1\r\n\r\nEXTRA";
        for step in [1, 2, 5, 100] {
            assert_eq!(decode_all("Transfer-Encoding: chunked\r\n", chunked, step).unwrap(), (b"abcde".to_vec(), true), "step {step}");
            assert_eq!(decode_all("Content-Length: 5\r\n", b"helloEXTRA", step).unwrap(), (b"hello".to_vec(), true));
            assert_eq!(decode_all("", b"until close", step).unwrap(), (b"until close".to_vec(), false));
        }
        // 还没结束：已经到的部分先交出来。
        assert_eq!(decode_all("Transfer-Encoding: chunked\r\n", b"5\r\nhel", 1).unwrap(), (b"hel".to_vec(), false));
        let mut d = BodyDecoder::new(false, 200, &[("Transfer-Encoding".into(), "chunked".into())]).unwrap();
        d.feed(b"5\r\nhel").unwrap();
        assert!(d.eof().is_err());
        assert!(BodyDecoder::new(false, 200, &[]).unwrap().eof().is_ok());
        assert!(decode_all("Transfer-Encoding: chunked\r\n", b"zz\r\n", 1).is_err());
        assert!(decode_all("Transfer-Encoding: chunked\r\n", b"1\r\nab\r\n", 1).is_err());
        // 没有正文的回应
        assert!(BodyDecoder::new(true, 200, &[("Content-Length".into(), "9".into())]).unwrap().done());
        assert!(BodyDecoder::new(false, 304, &[]).unwrap().done());
        assert!(BodyDecoder::new(false, 200, &[("Content-Length".into(), "0".into())]).unwrap().done());
    }

    #[test]
    fn streamed_bodies_have_no_size_limit() {
        let len = MAX_RESPONSE as u64 + 10;
        let mut d = BodyDecoder::new(false, 200, &[("Content-Length".into(), len.to_string())]).unwrap();
        let block = vec![0u8; 1 << 20];
        let mut total = 0u64;
        while !d.done() {
            total += d.feed(&block).unwrap().len() as u64;
        }
        assert_eq!(total, len);
        let mut d = BodyDecoder::new(false, 200, &[("Transfer-Encoding".into(), "chunked".into())]).unwrap();
        let mut got = d.feed(format!("{:x}\r\n", len).as_bytes()).unwrap().len() as u64;
        while got < len {
            got += d.feed(&block[..block.len().min((len - got) as usize)]).unwrap().len() as u64;
        }
        assert_eq!(d.feed(b"\r\n0\r\n\r\n").unwrap(), b"");
        assert!(d.done());
    }
}
