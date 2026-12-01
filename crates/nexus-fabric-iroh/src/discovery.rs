//! 统一发现与入网信令服务（R122、R123）：官方兼容托管模式与用户自建模式共用同一协议与代码库。
//!
//! 发现服务仅承担碰头与审批信令中转，属于不可信组件：
//! - 不能签发成员授权（`MembershipGrant`）或修改名册（`SignedRoster`）；
//! - 不提供私有网络公开枚举接口（防枚举）；
//! - 管理拉取/裁决接口要求网络根密钥 PoP 鉴权；设备拉取裁决接口要求申请设备私钥 PoP 鉴权；
//! - 同端口同时兼容 `/pkarr/*`（R62 短加入码）。

use crate::rendezvous;
use nexus_core_proto::enrollment::{
    EnrollmentError, RequestId, SignedDiscoveryAuth, SignedEnrollmentDecision,
    SignedEnrollmentRequest, SignedNetworkRendezvousRecord,
};
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 单条 HTTP 请求体最大字节数（256 KiB）。
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// 每个网络最多保留的待审批/近期请求数。
pub const MAX_REQUESTS_PER_NETWORK: usize = 256;
/// 单个来源 IP 在时间窗内允许提交的最大入网申请数。
pub const MAX_SUBMITS_PER_IP_PER_WINDOW: u32 = 30;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RETRIES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryMode {
    Hosted,
    SelfHosted,
}

impl DiscoveryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hosted => "hosted",
            Self::SelfHosted => "self-hosted",
        }
    }
}

fn now_ms() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    Timestamp(ms)
}

fn parse_key_hex(s: &str) -> Option<PublicKey> {
    s.parse::<NodeId>().ok().map(|id| id.public_key())
}

#[derive(Default)]
struct NetworkBucket {
    record: Option<SignedNetworkRendezvousRecord>,
    requests: HashMap<RequestId, SignedEnrollmentRequest>,
    decisions: HashMap<RequestId, SignedEnrollmentDecision>,
}

struct StoreInner {
    mode: DiscoveryMode,
    networks: HashMap<PublicKey, NetworkBucket>,
    submit_rates: HashMap<IpAddr, (Instant, u32)>,
}

/// 发现服务内存存储，支持官方兼容托管模拟与自建部署共用。
#[derive(Clone)]
pub struct DiscoveryStore {
    inner: Arc<Mutex<StoreInner>>,
    rendezvous: rendezvous::Store,
}

impl Default for DiscoveryStore {
    fn default() -> Self {
        Self::new(DiscoveryMode::SelfHosted)
    }
}

impl DiscoveryStore {
    pub fn new(mode: DiscoveryMode) -> Self {
        Self {
            inner: Arc::new(Mutex::new(StoreInner {
                mode,
                networks: HashMap::new(),
                submit_rates: HashMap::new(),
            })),
            rendezvous: rendezvous::Store::default(),
        }
    }

    pub fn mode(&self) -> DiscoveryMode {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).mode
    }

    pub fn rendezvous_store(&self) -> &rendezvous::Store {
        &self.rendezvous
    }

    /// 处理一条 `/v1/...` HTTP 请求，返回 `(status, content_type, body)`。
    pub fn handle(
        &self,
        peer_ip: Option<IpAddr>,
        method: &str,
        raw_target: &str,
        auth_header: Option<&str>,
        body: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        let path = raw_target.split('?').next().unwrap_or("");
        let now = now_ms();

        if method == "GET" && (path == "/v1/health" || path == "/healthz") {
            let mode = self.mode().as_str();
            let payload = format!(r#"{{"ok":true,"mode":"{mode}","version":1}}"#);
            return (200, "application/json", payload.into_bytes());
        }

        // 防枚举：不提供任何网络列表端点。
        let Some(rest) = path.strip_prefix("/v1/networks/") else {
            return (404, "text/plain", b"not found".to_vec());
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 2 {
            return (404, "text/plain", b"not found".to_vec());
        }
        let Some(network_id) = parse_key_hex(parts[0]) else {
            return (400, "text/plain", b"invalid network id".to_vec());
        };

        match (method, &parts[1..]) {
            ("PUT", ["record"]) => self.handle_put_record(network_id, path, auth_header, body, now),
            ("GET", ["record"]) => self.handle_get_record(network_id),
            ("POST", ["requests"]) => self.handle_submit_request(peer_ip, network_id, body, now),
            ("GET", ["requests"]) => self.handle_list_requests(network_id, path, auth_header, now),
            ("POST", ["requests", req_hex, "decision"]) => {
                let Some(req_id) = RequestId::from_hex(req_hex) else {
                    return (400, "text/plain", b"invalid request id".to_vec());
                };
                self.handle_post_decision(network_id, req_id, path, auth_header, body, now)
            }
            ("GET", ["requests", req_hex, "decision"]) => {
                let Some(req_id) = RequestId::from_hex(req_hex) else {
                    return (400, "text/plain", b"invalid request id".to_vec());
                };
                self.handle_get_decision(network_id, req_id, path, auth_header, now)
            }
            _ => (404, "text/plain", b"not found".to_vec()),
        }
    }

    fn verify_auth(
        auth_header: Option<&str>,
        expected_signer: &PublicKey,
        expected_network: &PublicKey,
        method: &str,
        path: &str,
        now: Timestamp,
    ) -> Result<(), (u16, &'static str, Vec<u8>)> {
        let Some(hdr) = auth_header else {
            return Err((401, "text/plain", b"missing X-Nexus-Auth".to_vec()));
        };
        let auth = SignedDiscoveryAuth::from_header_value(hdr)
            .map_err(|_| (401, "text/plain", b"malformed X-Nexus-Auth".to_vec()))?;
        auth.verify(expected_signer, expected_network, method, path, now)
            .map_err(|e| match e {
                EnrollmentError::UnauthorizedApprover | EnrollmentError::WrongNetwork => {
                    (403, "text/plain", b"forbidden".to_vec())
                }
                _ => (401, "text/plain", b"unauthorized".to_vec()),
            })
    }

    fn handle_put_record(
        &self,
        network_id: PublicKey,
        path: &str,
        auth_header: Option<&str>,
        body: &[u8],
        now: Timestamp,
    ) -> (u16, &'static str, Vec<u8>) {
        if let Err(resp) = Self::verify_auth(auth_header, &network_id, &network_id, "PUT", path, now) {
            return resp;
        }
        let Ok(record) = postcard::from_bytes::<SignedNetworkRendezvousRecord>(body) else {
            return (400, "text/plain", b"invalid record payload".to_vec());
        };
        if record.verify(&network_id).is_err() {
            return (400, "text/plain", b"invalid record signature".to_vec());
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = inner.networks.entry(network_id).or_default();
        if let Some(existing) = &bucket.record {
            if record.record.revision < existing.record.revision {
                return (409, "text/plain", b"stale revision".to_vec());
            }
        }
        bucket.record = Some(record);
        (200, "application/octet-stream", Vec::new())
    }

    fn handle_get_record(&self, network_id: PublicKey) -> (u16, &'static str, Vec<u8>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match inner.networks.get(&network_id).and_then(|b| b.record.as_ref()) {
            Some(rec) => (
                200,
                "application/octet-stream",
                postcard::to_allocvec(rec).unwrap_or_default(),
            ),
            None => (404, "text/plain", b"not found".to_vec()),
        }
    }

    fn handle_submit_request(
        &self,
        peer_ip: Option<IpAddr>,
        network_id: PublicKey,
        body: &[u8],
        now: Timestamp,
    ) -> (u16, &'static str, Vec<u8>) {
        let Ok(req) = postcard::from_bytes::<SignedEnrollmentRequest>(body) else {
            return (400, "text/plain", b"invalid request payload".to_vec());
        };
        if let Err(e) = req.verify(&network_id, now) {
            let status = match e {
                EnrollmentError::Expired => 410,
                EnrollmentError::WrongNetwork => 400,
                _ => 400,
            };
            return (status, "text/plain", e.to_string().into_bytes());
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = peer_ip {
            let now_inst = Instant::now();
            inner.submit_rates.retain(|_, (start, _)| now_inst.duration_since(*start) < RATE_WINDOW);
            let entry = inner.submit_rates.entry(ip).or_insert((now_inst, 0));
            if now_inst.duration_since(entry.0) >= RATE_WINDOW {
                *entry = (now_inst, 0);
            }
            if entry.1 >= MAX_SUBMITS_PER_IP_PER_WINDOW {
                return (429, "text/plain", b"rate limited".to_vec());
            }
            entry.1 += 1;
        }

        let bucket = inner.networks.entry(network_id).or_default();
        bucket.requests.retain(|id, r| bucket.decisions.contains_key(id) || now.0 < r.request.expires_at.0);

        let req_id = req.request.request_id;
        if let Some(existing) = bucket.requests.get(&req_id) {
            if existing.request.device_id != req.request.device_id {
                return (409, "text/plain", b"request id belongs to another device".to_vec());
            }
            return (200, "text/plain", b"duplicate".to_vec());
        }
        if bucket.requests.len() >= MAX_REQUESTS_PER_NETWORK {
            return (429, "text/plain", b"queue full".to_vec());
        }
        bucket.requests.insert(req_id, req);
        (201, "text/plain", b"created".to_vec())
    }

    fn handle_list_requests(
        &self,
        network_id: PublicKey,
        path: &str,
        auth_header: Option<&str>,
        now: Timestamp,
    ) -> (u16, &'static str, Vec<u8>) {
        if let Err(resp) = Self::verify_auth(auth_header, &network_id, &network_id, "GET", path, now) {
            return resp;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let list: Vec<SignedEnrollmentRequest> = match inner.networks.get_mut(&network_id) {
            Some(bucket) => {
                bucket.requests.retain(|id, r| bucket.decisions.contains_key(id) || now.0 < r.request.expires_at.0);
                bucket
                    .requests
                    .iter()
                    .filter(|(id, r)| !bucket.decisions.contains_key(id) && now.0 < r.request.expires_at.0)
                    .map(|(_, r)| r.clone())
                    .collect()
            }
            None => Vec::new(),
        };
        (
            200,
            "application/octet-stream",
            postcard::to_allocvec(&list).unwrap_or_default(),
        )
    }

    fn handle_post_decision(
        &self,
        network_id: PublicKey,
        req_id: RequestId,
        path: &str,
        auth_header: Option<&str>,
        body: &[u8],
        now: Timestamp,
    ) -> (u16, &'static str, Vec<u8>) {
        if let Err(resp) = Self::verify_auth(auth_header, &network_id, &network_id, "POST", path, now) {
            return resp;
        }
        let Ok(decision) = postcard::from_bytes::<SignedEnrollmentDecision>(body) else {
            return (400, "text/plain", b"invalid decision payload".to_vec());
        };
        if decision.decision.network_id != network_id || decision.decision.request_id != req_id {
            return (400, "text/plain", b"decision target mismatch".to_vec());
        }
        if decision
            .verify(&network_id, &req_id, &decision.decision.device_id, now)
            .is_err()
        {
            return (400, "text/plain", b"invalid decision signature".to_vec());
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = inner.networks.entry(network_id).or_default();
        if let Some(req) = bucket.requests.get(&req_id) {
            if req.request.device_id != decision.decision.device_id {
                return (409, "text/plain", b"device key mismatch".to_vec());
            }
        }
        bucket.decisions.insert(req_id, decision);
        (200, "application/octet-stream", Vec::new())
    }

    fn handle_get_decision(
        &self,
        network_id: PublicKey,
        req_id: RequestId,
        path: &str,
        auth_header: Option<&str>,
        now: Timestamp,
    ) -> (u16, &'static str, Vec<u8>) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bucket) = inner.networks.get(&network_id) else {
            return (404, "text/plain", b"not found".to_vec());
        };
        let expected_device = bucket
            .requests
            .get(&req_id)
            .map(|r| r.request.device_id.public_key())
            .or_else(|| bucket.decisions.get(&req_id).map(|d| d.decision.device_id.public_key()));
        let Some(device_pk) = expected_device else {
            return (404, "text/plain", b"not found".to_vec());
        };
        if let Err(resp) = Self::verify_auth(auth_header, &device_pk, &network_id, "GET", path, now) {
            return resp;
        }
        match bucket.decisions.get(&req_id) {
            Some(decision) => (
                200,
                "application/octet-stream",
                postcard::to_allocvec(decision).unwrap_or_default(),
            ),
            None => (404, "text/plain", b"pending".to_vec()),
        }
    }
}

/// 在单条流上处理一个 HTTP/1.1 发现服务或 `/pkarr` 请求。
pub async fn respond_with_ip<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
    store: &DiscoveryStore,
    peer_ip: Option<IpAddr>,
) -> io::Result<()> {
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::other("HTTP 请求头不完整"))?;
    let text = String::from_utf8_lossy(&head[..end]);
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let target = first.next().unwrap_or("").to_string();

    if target.starts_with("/pkarr/") {
        return rendezvous::respond_with_ip(stream, head, store.rendezvous_store(), peer_ip).await;
    }

    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("x-nexus-auth") {
                auth_header = Some(v.trim().to_string());
            }
        }
    }

    let (status, content_type, reply) = if content_length > MAX_BODY_BYTES {
        (413, "text/plain", b"payload too large".to_vec())
    } else {
        let mut body = head[end + 4..].to_vec();
        body.truncate(content_length);
        if body.len() < content_length {
            let mut rest = vec![0u8; content_length - body.len()];
            tokio::time::timeout(CLIENT_TIMEOUT, stream.read_exact(&mut rest))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "读取请求体超时"))??;
            body.extend_from_slice(&rest);
        }
        store.handle(peer_ip, &method, &target, auth_header.as_deref(), &body)
    };

    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let resp_head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    stream.write_all(resp_head.as_bytes()).await?;
    stream.write_all(&reply).await?;
    stream.shutdown().await
}

/// 启动独立发现服务（官方兼容模式或自建模式共用同一服务循环）。
pub async fn serve(listener: TcpListener, store: DiscoveryStore) -> io::Result<()> {
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let store = store.clone();
        tokio::spawn(async move {
            if let Ok(Ok(head)) =
                tokio::time::timeout(CLIENT_TIMEOUT, rendezvous::read_head(&mut stream)).await
            {
                let _ = respond_with_ip(&mut stream, &head, &store, Some(peer.ip())).await;
            }
        });
    }
}

fn parse_http_url(url: &str) -> io::Result<(String, String)> {
    let trimmed = url.trim().trim_end_matches('/');
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "当前内建 HTTP 客户端仅直连 http://（HTTPS 请在测试或自建环境经本地 TLS 代理转发）",
        ));
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "发现服务地址必须以 http:// 或 https:// 开头"));
    };
    let (host_port, prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    Ok((addr, prefix.to_string()))
}

async fn http_exchange_once(
    provider_url: &str,
    method: &str,
    path: &str,
    auth: Option<&SignedDiscoveryAuth>,
    body: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
    let (host_port, prefix) = parse_http_url(provider_url)?;
    let full_path = format!("{prefix}{path}");
    let mut stream = tokio::time::timeout(CLIENT_TIMEOUT, TcpStream::connect(&host_port))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("连接发现服务超时：{provider_url}")))?
        .map_err(|e| io::Error::new(e.kind(), format!("连不上发现服务 {provider_url}：{e}")))?;

    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(a) = auth {
        req.push_str("X-Nexus-Auth: ");
        req.push_str(&a.to_header_value());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    tokio::time::timeout(CLIENT_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "发送发现服务请求超时"))??;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(CLIENT_TIMEOUT, async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_BODY_BYTES + 16 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "发现服务响应体过大"));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "读取发现服务响应超时"))??;

    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "发现服务返回无效 HTTP 响应"))?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "发现服务返回无效状态码"))?;
    Ok((status, raw[end + 4..].to_vec()))
}

async fn http_exchange(
    provider_url: &str,
    method: &str,
    path: &str,
    auth: Option<&SignedDiscoveryAuth>,
    body: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
    let mut last_err = None;
    for attempt in 0..MAX_RETRIES {
        match http_exchange_once(provider_url, method, path, auth, body).await {
            Ok((status, data)) if status < 500 => return Ok((status, data)),
            Ok((status, data)) => {
                last_err = Some(io::Error::other(format!(
                    "发现服务暂时异常（HTTP {status}：{}）",
                    String::from_utf8_lossy(&data)
                )));
            }
            Err(e) => {
                let retryable = matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::UnexpectedEof
                );
                if !retryable {
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
        if attempt + 1 < MAX_RETRIES {
            tokio::time::sleep(Duration::from_millis(40 * (attempt as u64 + 1))).await;
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("发现服务不可用")))
}

fn net_hex(network_id: PublicKey) -> String {
    NodeId(network_id.0).to_string()
}

pub async fn publish_record(
    provider_url: &str,
    record: &SignedNetworkRendezvousRecord,
    auth: &SignedDiscoveryAuth,
) -> io::Result<()> {
    let path = format!("/v1/networks/{}/record", net_hex(record.record.network_id));
    let body = postcard::to_allocvec(record).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, "PUT", &path, Some(auth), &body).await?;
    if status == 200 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "发布网络发现记录失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub async fn resolve_record(
    provider_url: &str,
    network_id: PublicKey,
) -> io::Result<Option<SignedNetworkRendezvousRecord>> {
    let path = format!("/v1/networks/{}/record", net_hex(network_id));
    let (status, reply) = http_exchange(provider_url, "GET", &path, None, &[]).await?;
    match status {
        200 => postcard::from_bytes(&reply)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        404 => Ok(None),
        _ => Err(io::Error::other(format!(
            "查询网络发现记录失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        ))),
    }
}

pub async fn submit_request(
    provider_url: &str,
    request: &SignedEnrollmentRequest,
) -> io::Result<bool> {
    let path = format!("/v1/networks/{}/requests", net_hex(request.request.network_id));
    let body = postcard::to_allocvec(request).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, "POST", &path, None, &body).await?;
    match status {
        201 => Ok(true),
        200 => Ok(false),
        _ => Err(io::Error::other(format!(
            "提交入网申请失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        ))),
    }
}

pub async fn poll_requests(
    provider_url: &str,
    network_id: PublicKey,
    auth: &SignedDiscoveryAuth,
) -> io::Result<Vec<SignedEnrollmentRequest>> {
    let path = format!("/v1/networks/{}/requests", net_hex(network_id));
    let (status, reply) = http_exchange(provider_url, "GET", &path, Some(auth), &[]).await?;
    if status == 200 {
        postcard::from_bytes(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    } else {
        Err(io::Error::other(format!(
            "拉取待审批列表失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub async fn deliver_decision(
    provider_url: &str,
    decision: &SignedEnrollmentDecision,
    auth: &SignedDiscoveryAuth,
) -> io::Result<()> {
    let path = format!(
        "/v1/networks/{}/requests/{}/decision",
        net_hex(decision.decision.network_id),
        decision.decision.request_id
    );
    let body = postcard::to_allocvec(decision).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, "POST", &path, Some(auth), &body).await?;
    if status == 200 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "投递审批裁决失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub async fn poll_decision(
    provider_url: &str,
    network_id: PublicKey,
    request_id: RequestId,
    auth: &SignedDiscoveryAuth,
) -> io::Result<Option<SignedEnrollmentDecision>> {
    let path = format!(
        "/v1/networks/{}/requests/{}/decision",
        net_hex(network_id),
        request_id
    );
    let (status, reply) = http_exchange(provider_url, "GET", &path, Some(auth), &[]).await?;
    match status {
        200 => postcard::from_bytes(&reply)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        404 => Ok(None),
        _ => Err(io::Error::other(format!(
            "查询入网裁决失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::crypto::SecretKey;
    use nexus_core_proto::enrollment::{
        DiscoveryAuthPayload, EnrollmentQueue, EnrollmentRequest, GrantId,
        NetworkRendezvousRecord, DEFAULT_GRANT_TTL_MS, DEFAULT_REQUEST_TTL_MS,
    };
    use nexus_core_proto::roster::{Device, DeviceRole, Roster};

    fn key(seed: u8) -> SecretKey {
        SecretKey::from_seed([seed; 32])
    }

    async fn run_discovery_contract_suite(mode: DiscoveryMode) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let store = DiscoveryStore::new(mode);
        let srv = tokio::spawn(serve(listener, store));

        let (st, health_body) = http_exchange(&url, "GET", "/v1/health", None, &[]).await.unwrap();
        assert_eq!(st, 200);
        let health_str = String::from_utf8_lossy(&health_body);
        assert!(health_str.contains(mode.as_str()), "{health_str}");
        let (st_enum, _) = http_exchange(&url, "GET", "/v1/networks", None, &[]).await.unwrap();
        assert_eq!(st_enum, 404, "must never enumerate private networks");

        let root = key(1);
        let admin = key(2);
        let dev = key(3);
        let attacker = key(4);
        let now = now_ms();
        let net_id = root.public();
        let net_str = net_hex(net_id);

        let rec = NetworkRendezvousRecord {
            network_id: net_id,
            admin_node_id: NodeId(admin.public().0),
            relay_url: Some("https://relay.example.test".into()),
            discovery_url: url.clone(),
            revision: 1,
            updated_at: now,
        }
        .sign(&root);
        let rec_path = format!("/v1/networks/{net_str}/record");
        let auth_put = DiscoveryAuthPayload {
            signer: net_id,
            network_id: net_id,
            method: "PUT".into(),
            path: rec_path.clone(),
            timestamp: now,
            nonce: [1; 16],
        }
        .sign(&root);
        publish_record(&url, &rec, &auth_put).await.unwrap();
        let resolved = resolve_record(&url, net_id).await.unwrap().unwrap();
        assert_eq!(resolved, rec);

        let req_id = RequestId([9; 16]);
        let req = EnrollmentRequest {
            request_id: req_id,
            network_id: net_id,
            device_id: NodeId(dev.public().0),
            device_name: "pixel-test".into(),
            platform: "android".into(),
            addr_hint: "127.0.0.1:9000".into(),
            challenge_nonce: [7; 16],
            provider_url: url.clone(),
            created_at: now,
            expires_at: Timestamp(now.0 + DEFAULT_REQUEST_TTL_MS),
        }
        .sign(&dev);
        assert!(submit_request(&url, &req).await.unwrap());
        assert!(!submit_request(&url, &req).await.unwrap(), "duplicate submit must be idempotent");

        let list_path = format!("/v1/networks/{net_str}/requests");
        let (st_no_auth, _) = http_exchange(&url, "GET", &list_path, None, &[]).await.unwrap();
        assert_eq!(st_no_auth, 401);
        let bad_auth = DiscoveryAuthPayload {
            signer: attacker.public(),
            network_id: net_id,
            method: "GET".into(),
            path: list_path.clone(),
            timestamp: now,
            nonce: [2; 16],
        }
        .sign(&attacker);
        assert!(poll_requests(&url, net_id, &bad_auth).await.is_err());

        let admin_auth = DiscoveryAuthPayload {
            signer: net_id,
            network_id: net_id,
            method: "GET".into(),
            path: list_path,
            timestamp: now,
            nonce: [3; 16],
        }
        .sign(&root);
        let pending = poll_requests(&url, net_id, &admin_auth).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].request.request_id, req_id);

        let roster = Roster {
            root: net_id,
            version: 1,
            devices: vec![Device {
                node_id: NodeId(admin.public().0),
                name: "admin-pc".into(),
                role: DeviceRole::Admin,
                added_at: now,
            }],
            revoked_agents: Vec::new(),
            web_keys: Vec::new(),
            anchor: None,
        };
        let mut queue = EnrollmentQueue::default();
        queue.submit(&pending[0], &net_id, now).unwrap();
        let (decision, _, _) = queue
            .approve(
                req_id,
                None,
                NodeId(admin.public().0),
                &root,
                &roster,
                vec![],
                GrantId([55; 16]),
                DEFAULT_GRANT_TTL_MS,
                now,
            )
            .unwrap();
        let dec_path = format!("/v1/networks/{net_str}/requests/{req_id}/decision");
        let dec_auth = DiscoveryAuthPayload {
            signer: net_id,
            network_id: net_id,
            method: "POST".into(),
            path: dec_path.clone(),
            timestamp: now,
            nonce: [4; 16],
        }
        .sign(&root);
        deliver_decision(&url, &decision, &dec_auth).await.unwrap();

        let snoop_auth = DiscoveryAuthPayload {
            signer: attacker.public(),
            network_id: net_id,
            method: "GET".into(),
            path: dec_path.clone(),
            timestamp: now,
            nonce: [5; 16],
        }
        .sign(&attacker);
        assert!(poll_decision(&url, net_id, req_id, &snoop_auth).await.is_err());

        let dev_auth = DiscoveryAuthPayload {
            signer: dev.public(),
            network_id: net_id,
            method: "GET".into(),
            path: dec_path,
            timestamp: now,
            nonce: [6; 16],
        }
        .sign(&dev);
        let fetched = poll_decision(&url, net_id, req_id, &dev_auth).await.unwrap().unwrap();
        assert!(fetched.verify(&net_id, &req_id, &NodeId(dev.public().0), now).is_ok());

        srv.abort();
    }

    #[tokio::test]
    async fn hosted_mode_and_self_hosted_pass_identical_contract_suite() {
        run_discovery_contract_suite(DiscoveryMode::Hosted).await;
        run_discovery_contract_suite(DiscoveryMode::SelfHosted).await;
    }
}
