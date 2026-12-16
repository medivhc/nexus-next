//! 统一发现与入网信令服务（R122、R123）：官方兼容托管模式与用户自建模式共用同一协议与代码库。
//!
//! 发现服务仅承担碰头与审批信令中转，属于不可信组件：
//! - 不能签发成员授权（`MembershipGrant`）或修改名册（`SignedRoster`）；
//! - 不提供私有网络公开枚举接口（防枚举）；
//! - 管理拉取/裁决接口要求网络根密钥 PoP 鉴权；设备拉取裁决接口要求申请设备私钥 PoP 鉴权；
//! - 同端口同时兼容 `/pkarr/*`（R62 短加入码）。

use crate::egress_proxy::{self, ProxyEndpoint};
use crate::rendezvous;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONNECTION, CONTENT_TYPE, HOST};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nexus_core_proto::enrollment::{
    split_discovery_pin, valid_discovery_url, EnrollmentError, RequestId, SignedDiscoveryAuth, SignedEnrollmentDecision,
    SignedEnrollmentRequest, SignedNetworkRendezvousRecord, DEFAULT_REQUEST_TTL_MS,
};
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
use url::{Position, Url};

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

impl NetworkBucket {
    fn expire(&mut self, now: Timestamp) {
        self.decisions.retain(|id, decision| {
            let expires = self.requests.get(id).map_or_else(
                || decision.decision.decided_at.0.saturating_add(DEFAULT_REQUEST_TTL_MS),
                |request| request.request.expires_at.0,
            );
            now.0 < expires
        });
        self.requests.retain(|_, request| now.0 < request.request.expires_at.0);
    }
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
        bucket.expire(now);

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
                bucket.expire(now);
                bucket
                    .requests
                    .iter()
                    .filter(|(id, _)| !bucket.decisions.contains_key(id))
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
        bucket.expire(now);
        if let Some(existing) = bucket.decisions.get(&req_id) {
            return if existing == &decision {
                (200, "application/octet-stream", Vec::new())
            } else {
                (409, "text/plain", b"request already decided".to_vec())
            };
        }
        if let Some(req) = bucket.requests.get(&req_id) {
            if req.request.device_id != decision.decision.device_id {
                return (409, "text/plain", b"device key mismatch".to_vec());
            }
        } else if now.0 >= decision.decision.decided_at.0.saturating_add(DEFAULT_REQUEST_TTL_MS) {
            return (410, "text/plain", b"decision expired".to_vec());
        }
        if bucket.decisions.len() >= MAX_REQUESTS_PER_NETWORK {
            return (429, "text/plain", b"queue full".to_vec());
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
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bucket) = inner.networks.get_mut(&network_id) else {
            return (404, "text/plain", b"not found".to_vec());
        };
        bucket.expire(now);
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

async fn http_exchange_once(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    method: &str,
    path: &str,
    auth: Option<&SignedDiscoveryAuth>,
    body: &[u8],
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<(u16, Vec<u8>)> {
    let invalid_url = || io::Error::new(io::ErrorKind::InvalidInput, "发现服务地址无效");
    if !valid_discovery_url(provider_url) {
        return Err(invalid_url());
    }
    let (base, pin) = split_discovery_pin(provider_url.trim());
    let url = Url::parse(base).map_err(|_| invalid_url())?;
    let host = match url.host().ok_or_else(invalid_url)? {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    let port = url.port_or_known_default().ok_or_else(invalid_url)?;
    let target = format!("{}{path}", url.path().trim_end_matches('/'));
    let mut request = Request::builder()
        .method(method)
        .uri(target)
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONNECTION, "close");
    if let Some(auth) = auth {
        request = request.header("x-nexus-auth", auth.to_header_value());
    }
    let request = request.body(Full::new(Bytes::copy_from_slice(body))).map_err(io::Error::other)?;

    tokio::time::timeout(egress_proxy::request_timeout(proxy, CLIENT_TIMEOUT), async {
        let stream = egress_proxy::connect(proxy, &host, port).await?;
        if url.scheme() == "http" {
            return exchange_request(stream, request).await;
        }
        let mut tls = tls.cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "缺少发现服务 TLS 配置")
        })?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Each connection must expose the actual peer certificate before any HTTP data is sent.
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        let server_name = rustls_pki_types::ServerName::try_from(host).map_err(|_| invalid_url())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(server_name, stream).await?;
        if let Some(pin) = pin {
            let cert = stream.get_ref().1.peer_certificates().and_then(|chain| chain.first());
            if !cert.is_some_and(|cert| format!("{:x}", Sha256::digest(cert.as_ref())).eq_ignore_ascii_case(pin)) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "发现服务 TLS 证书指纹不匹配"));
            }
        }
        exchange_request(stream, request).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "发现服务请求超时"))?
}

async fn exchange_request<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    request: Request<Full<Bytes>>,
) -> io::Result<(u16, Vec<u8>)> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(connection);
    let response = sender.send_request(request).await.map_err(io::Error::other)?;
    let status = response.status().as_u16();
    let body = Limited::new(response.into_body(), MAX_BODY_BYTES + 16 * 1024)
        .collect()
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok((status, body.to_bytes().to_vec()))
}

/// 中继健康检查（R127）：GET `<中继>/ping`，在 `timeout` 内回 200 才算活着。
pub(crate) async fn relay_ping(relay_url: &str, tls: &rustls::ClientConfig, timeout: Duration, proxy: Option<&ProxyEndpoint>) -> io::Result<()> {
    let invalid_url = || io::Error::new(io::ErrorKind::InvalidInput, "中继地址无效");
    let url = Url::parse(relay_url).map_err(|_| invalid_url())?;
    let host = match url.host().ok_or_else(invalid_url)? {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    let port = url.port_or_known_default().ok_or_else(invalid_url)?;
    let request = Request::builder()
        .method("GET")
        .uri("/ping")
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(CONNECTION, "close")
        .body(Full::new(Bytes::new()))
        .map_err(io::Error::other)?;
    let status = tokio::time::timeout(timeout, async {
        let stream = egress_proxy::connect(proxy, &host, port).await?;
        if url.scheme() == "http" {
            return exchange_request(stream, request).await;
        }
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = rustls_pki_types::ServerName::try_from(host).map_err(|_| invalid_url())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(server_name, stream).await?;
        exchange_request(stream, request).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "中继健康检查超时"))??
    .0;
    if status == 200 {
        Ok(())
    } else {
        Err(io::Error::other(format!("中继健康检查回应 HTTP {status}")))
    }
}

async fn http_exchange(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    method: &str,
    path: &str,
    auth: Option<&SignedDiscoveryAuth>,
    body: &[u8],
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<(u16, Vec<u8>)> {
    let mut last_err = None;
    for attempt in 0..MAX_RETRIES {
        match http_exchange_once(provider_url, tls, method, path, auth, body, proxy).await {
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

/// 推送唤醒（R136）：向 UnifiedPush 推送地址 POST 不透明的唤醒内容，返回 HTTP 状态码。
/// 只接受 https；回环地址上的明文 http 只在测试里（环境变量 `NEXUS_PUSH_ALLOW_LOOPBACK_HTTP=1`）允许，
/// 免得审批设备借推送让本机向自己的本地服务发请求。请求只带 Host、TTL、Urgency、内容类型与长度，
/// 不带 User-Agent、设备名或任何业务信息；不跟随重定向、不重试（推送丢失不改变授权结果）。
pub(crate) async fn push_post(endpoint: &str, tls: &rustls::ClientConfig, headers: Vec<(String, String)>, body: Vec<u8>, proxy: Option<&ProxyEndpoint>) -> io::Result<u16> {
    let invalid_url = || io::Error::new(io::ErrorKind::InvalidInput, "推送地址无效");
    let url = Url::parse(endpoint).map_err(|_| invalid_url())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid_url());
    }
    let host = match url.host().ok_or_else(invalid_url)? {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    let loopback = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback && std::env::var_os("NEXUS_PUSH_ALLOW_LOOPBACK_HTTP").is_some_and(|v| v == "1") => {}
        "http" => return Err(io::Error::new(io::ErrorKind::InvalidInput, "推送地址必须是 https（明文 http 只在测试里允许）")),
        _ => return Err(invalid_url()),
    }
    let port = url.port_or_known_default().ok_or_else(invalid_url)?;
    let target = &url[Position::BeforePath..Position::AfterQuery];
    let mut builder = Request::builder()
        .method("POST")
        .uri(if target.is_empty() { "/" } else { target })
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(CONTENT_TYPE, "application/octet-stream")
        .header("ttl", "60")
        .header("urgency", "high")
        .header(CONNECTION, "close");
    for (name, value) in &headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder.body(Full::new(Bytes::from(body))).map_err(io::Error::other)?;
    tokio::time::timeout(egress_proxy::request_timeout(proxy, CLIENT_TIMEOUT), async {
        let stream = egress_proxy::connect(proxy, &host, port).await?;
        if url.scheme() == "http" {
            return exchange_request(stream, request).await;
        }
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = rustls_pki_types::ServerName::try_from(host).map_err(|_| invalid_url())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(server_name, stream).await?;
        exchange_request(stream, request).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "推送中继请求超时"))?
    .map(|(status, _)| status)
}

fn net_hex(network_id: PublicKey) -> String {
    NodeId(network_id.0).to_string()
}

pub(crate) async fn publish_record(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    record: &SignedNetworkRendezvousRecord,
    auth: &SignedDiscoveryAuth,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<()> {
    let path = format!("/v1/networks/{}/record", net_hex(record.record.network_id));
    let body = postcard::to_allocvec(record).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, tls, "PUT", &path, Some(auth), &body, proxy).await?;
    if status == 200 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "发布网络发现记录失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub(crate) async fn resolve_record(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    network_id: PublicKey,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<Option<SignedNetworkRendezvousRecord>> {
    let path = format!("/v1/networks/{}/record", net_hex(network_id));
    let (status, reply) = http_exchange(provider_url, tls, "GET", &path, None, &[], proxy).await?;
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

pub(crate) async fn submit_request(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    request: &SignedEnrollmentRequest,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<bool> {
    let path = format!("/v1/networks/{}/requests", net_hex(request.request.network_id));
    let body = postcard::to_allocvec(request).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, tls, "POST", &path, None, &body, proxy).await?;
    match status {
        201 => Ok(true),
        200 => Ok(false),
        _ => Err(io::Error::other(format!(
            "提交入网申请失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        ))),
    }
}

pub(crate) async fn poll_requests(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    network_id: PublicKey,
    auth: &SignedDiscoveryAuth,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<Vec<SignedEnrollmentRequest>> {
    let path = format!("/v1/networks/{}/requests", net_hex(network_id));
    let (status, reply) = http_exchange(provider_url, tls, "GET", &path, Some(auth), &[], proxy).await?;
    if status == 200 {
        postcard::from_bytes(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    } else {
        Err(io::Error::other(format!(
            "拉取待审批列表失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub(crate) async fn deliver_decision(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    decision: &SignedEnrollmentDecision,
    auth: &SignedDiscoveryAuth,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<()> {
    let path = format!(
        "/v1/networks/{}/requests/{}/decision",
        net_hex(decision.decision.network_id),
        decision.decision.request_id
    );
    let body = postcard::to_allocvec(decision).map_err(|e| io::Error::other(e.to_string()))?;
    let (status, reply) = http_exchange(provider_url, tls, "POST", &path, Some(auth), &body, proxy).await?;
    if status == 200 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "投递审批裁决失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        )))
    }
}

pub(crate) async fn poll_decision(
    provider_url: &str,
    tls: Option<&rustls::ClientConfig>,
    network_id: PublicKey,
    request_id: RequestId,
    auth: &SignedDiscoveryAuth,
    proxy: Option<&ProxyEndpoint>,
) -> io::Result<Option<SignedEnrollmentDecision>> {
    let path = format!(
        "/v1/networks/{}/requests/{}/decision",
        net_hex(network_id),
        request_id
    );
    let (status, reply) = http_exchange(provider_url, tls, "GET", &path, Some(auth), &[], proxy).await?;
    match status {
        200 => postcard::from_bytes(&reply)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        404 if reply == b"not found" => Err(io::Error::new(io::ErrorKind::NotFound, "发现服务尚未收到入网申请")),
        404 => Ok(None),
        _ => Err(io::Error::other(format!(
            "查询入网裁决失败（HTTP {status}：{}）",
            String::from_utf8_lossy(&reply)
        ))),
    }
}

#[cfg(test)]
mod tests {
    // covers: R122, R123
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

    #[tokio::test]
    async fn https_checks_name_and_pin_before_sending_http() {
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let leaf = cert.der().clone();
        let pin = format!("{:x}", Sha256::digest(leaf.as_ref()));
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
            )
            .unwrap();
        let mut trust = rustls::RootCertStore::empty();
        trust.add(leaf).unwrap();
        let client = rustls::ClientConfig::builder().with_root_certificates(trust).with_no_client_auth();
        let untrusted = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let srv = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            while let Ok((stream, _)) = listener.accept().await {
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    if let Ok(head) = rendezvous::read_head(&mut stream).await {
                        let head = std::str::from_utf8(&head).unwrap();
                        assert!(head.starts_with("GET /discovery/v1/health HTTP/1.1\r\n"));
                        observed.fetch_add(1, Ordering::SeqCst);
                        stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n").await.unwrap();
                    }
                    let _ = stream.shutdown().await;
                }
            }
        });

        let url = format!("https://localhost:{port}/discovery");
        let pinned = nexus_core_proto::enrollment::discovery_url_with_pin(&url, Some(&pin));
        let (status, body) = http_exchange(&pinned, Some(&client), "GET", "/v1/health", None, &[], None).await.unwrap();
        assert_eq!((status, body.as_slice()), (200, b"ok".as_slice()));

        let bad_pin = nexus_core_proto::enrollment::discovery_url_with_pin(&url, Some(&"0".repeat(64)));
        assert_eq!(
            http_exchange(&bad_pin, Some(&client), "GET", "/v1/health", None, &[], None).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
        );
        assert!(http_exchange(&pinned, Some(&untrusted), "GET", "/v1/health", None, &[], None).await.is_err());
        let ip = pinned.replace("localhost", "127.0.0.1");
        assert!(http_exchange(&ip, Some(&client), "GET", "/v1/health", None, &[], None).await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    async fn run_discovery_contract_suite(mode: DiscoveryMode) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let store = DiscoveryStore::new(mode);
        let srv = tokio::spawn(serve(listener, store.clone()));

        let (st, health_body) = http_exchange(&url, None, "GET", "/v1/health", None, &[], None).await.unwrap();
        assert_eq!(st, 200);
        let health_str = String::from_utf8_lossy(&health_body);
        assert!(health_str.contains(mode.as_str()), "{health_str}");
        let (st_enum, _) = http_exchange(&url, None, "GET", "/v1/networks", None, &[], None).await.unwrap();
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
        publish_record(&url, None, &rec, &auth_put, None).await.unwrap();
        let resolved = resolve_record(&url, None, net_id, None).await.unwrap().unwrap();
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
        assert!(submit_request(&url, None, &req, None).await.unwrap());
        assert!(!submit_request(&url, None, &req, None).await.unwrap(), "duplicate submit must be idempotent");

        let list_path = format!("/v1/networks/{net_str}/requests");
        let (st_no_auth, _) = http_exchange(&url, None, "GET", &list_path, None, &[], None).await.unwrap();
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
        assert!(poll_requests(&url, None, net_id, &bad_auth, None).await.is_err());

        let admin_auth = DiscoveryAuthPayload {
            signer: net_id,
            network_id: net_id,
            method: "GET".into(),
            path: list_path,
            timestamp: now,
            nonce: [3; 16],
        }
        .sign(&root);
        let pending = poll_requests(&url, None, net_id, &admin_auth, None).await.unwrap();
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
        deliver_decision(&url, None, &decision, &dec_auth, None).await.unwrap();
        deliver_decision(&url, None, &decision, &dec_auth, None).await.unwrap();

        let snoop_auth = DiscoveryAuthPayload {
            signer: attacker.public(),
            network_id: net_id,
            method: "GET".into(),
            path: dec_path.clone(),
            timestamp: now,
            nonce: [5; 16],
        }
        .sign(&attacker);
        assert!(poll_decision(&url, None, net_id, req_id, &snoop_auth, None).await.is_err());

        let dev_auth = DiscoveryAuthPayload {
            signer: dev.public(),
            network_id: net_id,
            method: "GET".into(),
            path: dec_path,
            timestamp: now,
            nonce: [6; 16],
        }
        .sign(&dev);
        let fetched = poll_decision(&url, None, net_id, req_id, &dev_auth, None).await.unwrap().unwrap();
        assert!(fetched.verify(&net_id, &req_id, &NodeId(dev.public().0), now).is_ok());
        assert_eq!(fetched, decision);
        {
            let mut inner = store.inner.lock().unwrap();
            let bucket = inner.networks.get_mut(&net_id).unwrap();
            bucket.expire(req.request.expires_at);
            assert!(bucket.requests.is_empty());
            assert!(bucket.decisions.is_empty());
        }
        assert_eq!(
            poll_decision(&url, None, net_id, req_id, &dev_auth, None).await.unwrap_err().kind(),
            io::ErrorKind::NotFound,
        );

        srv.abort();
    }

    #[tokio::test]
    async fn hosted_mode_and_self_hosted_pass_identical_contract_suite() {
        run_discovery_contract_suite(DiscoveryMode::Hosted).await;
        run_discovery_contract_suite(DiscoveryMode::SelfHosted).await;
    }
    /// 真隧道假代理：记录 CONNECT 目标，200 后双向转发到目标。
    async fn tunneling_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let seen = targets.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(head) = rendezvous::read_head(&mut stream).await else { return };
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                    seen.lock().unwrap().push(target.clone());
                    let Ok(mut upstream) = TcpStream::connect(&target).await else { return };
                    if stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
                        return;
                    }
                    // CONNECT 头之后同段到达的隧道字节不能丢。
                    let end = head.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(head.len());
                    if end < head.len() && upstream.write_all(&head[end..]).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
        });
        (port, targets)
    }

    /// R197：发现服务客户端经出站代理 CONNECT 到达（旧代码裸 TcpStream 直连，
    /// 本测试在旧代码下必失败：代理收不到 CONNECT）。直连形态由契约套件覆盖。
    #[tokio::test]
    async fn discovery_submit_goes_through_egress_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let srv = tokio::spawn(serve(listener, DiscoveryStore::new(DiscoveryMode::SelfHosted)));
        let (proxy_port, targets) = tunneling_proxy().await;
        let proxy = crate::egress_proxy::EgressProxy::parse(&format!("http://127.0.0.1:{proxy_port}"))
            .unwrap()
            .resolve()
            .unwrap()
            .unwrap();

        let root = key(11);
        let dev = key(12);
        let now = now_ms();
        let req = EnrollmentRequest {
            request_id: RequestId([21; 16]),
            network_id: root.public(),
            device_id: NodeId(dev.public().0),
            device_name: "sandbox-node".into(),
            platform: "linux".into(),
            addr_hint: String::new(),
            challenge_nonce: [7; 16],
            provider_url: url.clone(),
            created_at: now,
            expires_at: Timestamp(now.0 + DEFAULT_REQUEST_TTL_MS),
        }
        .sign(&dev);
        assert!(submit_request(&url, None, &req, Some(&proxy)).await.unwrap());
        assert_eq!(targets.lock().unwrap().as_slice(), [addr.to_string()], "申请必须经代理 CONNECT 到达发现服务");

        // 代理不可达：明确报错，不静默直连（直连本来能通，报错即证明没回退）。
        let dead = crate::egress_proxy::ProxyEndpoint::parse("http://127.0.0.1:9").unwrap();
        let err = submit_request(&url, None, &req, Some(&dead)).await.unwrap_err();
        assert!(err.to_string().contains("出站代理"), "{err}");
        srv.abort();
    }

    /// R197 盲评修复：慢代理（CONNECT 延迟 6 秒，超过旧外层 5 秒预算）下，
    /// 用 egress_timeout 放大后的预算 submit 仍成功。
    #[tokio::test]
    async fn discovery_submit_survives_slow_proxy_with_egress_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let srv = tokio::spawn(serve(listener, DiscoveryStore::new(DiscoveryMode::SelfHosted)));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = proxy_listener.accept().await {
                tokio::spawn(async move {
                    let Ok(head) = rendezvous::read_head(&mut stream).await else { return };
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let Ok(mut upstream) = TcpStream::connect(&target).await else { return };
                    if stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
        });
        let proxy = crate::egress_proxy::ProxyEndpoint::parse(&format!("http://127.0.0.1:{proxy_port}")).unwrap();
        let root = key(13);
        let dev = key(14);
        let now = now_ms();
        let req = EnrollmentRequest {
            request_id: RequestId([22; 16]),
            network_id: root.public(),
            device_id: NodeId(dev.public().0),
            device_name: "slow-proxy".into(),
            platform: "linux".into(),
            addr_hint: String::new(),
            challenge_nonce: [7; 16],
            provider_url: url.clone(),
            created_at: now,
            expires_at: Timestamp(now.0 + DEFAULT_REQUEST_TTL_MS),
        }
        .sign(&dev);
        let budget = crate::egress_proxy::request_timeout(Some(&proxy), Duration::from_secs(5));
        assert!(budget >= Duration::from_secs(20));
        let ok = tokio::time::timeout(budget, submit_request(&url, None, &req, Some(&proxy))).await;
        assert!(matches!(ok, Ok(Ok(true))), "{ok:?}");
        srv.abort();
    }
}
