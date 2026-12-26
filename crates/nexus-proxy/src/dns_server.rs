//! 本地 UDP 分流 DNS 服务（R406 / F406-3）。
//!
//! 关键特性：
//! - `A` / `AAAA` 查询（未命中 `fake-ip-filter` 且非 `.internal`）立即返回双栈 FakeIPv4/FakeIPv6；
//! - `.internal` 查询优先走网内 MagicDNS 回调；
//! - `HTTPS`(65) / `SVCB`(64) / `SRV`(33) / `TXT`(16) / `MX`(15) / `CNAME`(5) 等全记录类型
//!   与 `fake-ip-filter` 域名完整透传至上游 UDP DNS，**绝不静默丢弃非 A/AAAA 记录**。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nexus_proxy_core::dns::{
    parse_dns_question, plan_dns_query, DnsQueryAction, DnsRecordType, DnsUpstream,
    DualStackFakeIpPool, SplitDnsConfig,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore};
use tokio_rustls::TlsConnector;

const MAX_INFLIGHT_DNS_QUERIES: usize = 256;
const MAX_DNS_MESSAGE_BYTES: usize = 65535;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);

/// 可注入的网内 `.internal` MagicDNS 解析回调。
pub type MagicDnsResolver =
    Arc<dyn Fn(&str, DnsRecordType) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> + Send + Sync>;

/// 单进程本地 UDP 分流 DNS 服务器。
pub struct SplitDnsServer {
    listen_addr: SocketAddr,
    pool: Arc<RwLock<DualStackFakeIpPool>>,
}

impl SplitDnsServer {
    pub async fn bind(
        bind_addr: SocketAddr,
        cfg: SplitDnsConfig,
        pool: Arc<RwLock<DualStackFakeIpPool>>,
        magic_dns: Option<MagicDnsResolver>,
    ) -> io::Result<Self> {
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental DNS listener requires loopback",
            ));
        }
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let listen_addr = socket.local_addr()?;
        let cfg = Arc::new(cfg);
        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));

        let sock_loop = Arc::clone(&socket);
        let pool_loop = Arc::clone(&pool);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock_loop.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                    // 并发上限已满：主动丢弃超量 UDP 查询，防止无界任务放大 OOM。
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock = Arc::clone(&sock_loop);
                let cfg = Arc::clone(&cfg);
                let pool = Arc::clone(&pool_loop);
                let magic = magic_dns.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(resp) = handle_dns_query(&query, &cfg, &pool, magic.as_ref()).await
                    {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        });

        Ok(Self { listen_addr, pool })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn pool(&self) -> &Arc<RwLock<DualStackFakeIpPool>> {
        &self.pool
    }
}

async fn handle_dns_query(
    query: &[u8],
    cfg: &SplitDnsConfig,
    pool: &Arc<RwLock<DualStackFakeIpPool>>,
    magic_dns: Option<&MagicDnsResolver>,
) -> Option<Vec<u8>> {
    let q = parse_dns_question(query)?;
    let lower = q.qname.trim_end_matches('.').to_ascii_lowercase();
    let action = if lower == "internal" || lower.ends_with(".internal") {
        DnsQueryAction::ResolveMagicDns
    } else if matches!(q.qtype, DnsRecordType::A | DnsRecordType::Aaaa)
        && !cfg.should_bypass_fake_ip(&lower)
    {
        let mut p = pool.write().await;
        plan_dns_query(&q, cfg, &mut p)
    } else {
        DnsQueryAction::ForwardUpstream(cfg.select_upstreams(&lower).to_vec())
    };

    match action {
        DnsQueryAction::RespondFakeIp { v4, v6 } => match q.qtype {
            DnsRecordType::A => Some(build_ip_response(query, q.tx_id, &v4)),
            DnsRecordType::Aaaa => Some(build_ip_response(query, q.tx_id, &v6)),
            _ => Some(build_empty_noerror(query, q.tx_id)),
        },
        DnsQueryAction::ResolveMagicDns => {
            let Some(resolver) = magic_dns else {
                return Some(build_rcode_response(query, q.tx_id, 3)); // NXDOMAIN
            };
            let Some((v4, v6)) = resolver(&q.qname, q.qtype) else {
                return Some(build_rcode_response(query, q.tx_id, 3)); // NXDOMAIN
            };
            match q.qtype {
                DnsRecordType::A => v4
                    .map(|ip| build_ip_response(query, q.tx_id, &ip.octets()))
                    .or_else(|| Some(build_empty_noerror(query, q.tx_id))),
                DnsRecordType::Aaaa => v6
                    .map(|ip| build_ip_response(query, q.tx_id, &ip.octets()))
                    .or_else(|| Some(build_empty_noerror(query, q.tx_id))),
                _ => Some(build_empty_noerror(query, q.tx_id)),
            }
        }
        DnsQueryAction::ForwardUpstream(upstreams) => {
            for up in &upstreams {
                if let Ok(resp) =
                    forward_to_upstream(query, q.tx_id, up, DNS_UPSTREAM_TIMEOUT).await
                {
                    return Some(resp);
                }
            }
            for up in &cfg.fallback {
                if let Ok(resp) =
                    forward_to_upstream(query, q.tx_id, up, DNS_UPSTREAM_TIMEOUT).await
                {
                    return Some(resp);
                }
            }
            Some(build_rcode_response(query, q.tx_id, 2)) // SERVFAIL
        }
    }
}

async fn forward_to_upstream(
    query: &[u8],
    expected_tx_id: u16,
    upstream: &DnsUpstream,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    match upstream {
        DnsUpstream::Udp(addr_str) => {
            let addr = addr_str
                .parse::<SocketAddr>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid udp dns addr"))?;
            forward_udp_dns(query, expected_tx_id, addr, timeout).await
        }
        DnsUpstream::Tcp(addr_str) => {
            let addr = addr_str
                .parse::<SocketAddr>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tcp dns addr"))?;
            forward_tcp_dns(query, expected_tx_id, addr, timeout).await
        }
        DnsUpstream::DoT(target) => {
            forward_dot_dns_with_tls(query, expected_tx_id, target, timeout, default_tls_config())
                .await
        }
        DnsUpstream::DoH(url) => {
            forward_doh_dns_with_tls(query, expected_tx_id, url, timeout, default_tls_config())
                .await
        }
        DnsUpstream::DoQ(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DoQ upstream requires QUIC transport",
        )),
    }
}

fn default_tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn ensure_loopback(addr: SocketAddr) -> io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "experimental DNS upstream requires loopback",
        ));
    }
    Ok(())
}

fn validate_dns_response(resp: &[u8], expected_tx_id: u16) -> io::Result<()> {
    if resp.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns response too short",
        ));
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != expected_tx_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns response tx_id mismatch",
        ));
    }
    Ok(())
}

async fn forward_udp_dns(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    ensure_loopback(upstream)?;
    let bind: SocketAddr = if upstream.is_ipv4() {
        "127.0.0.1:0".parse().expect("valid v4 bind")
    } else {
        "[::1]:0".parse().expect("valid v6 bind")
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.send_to(query, upstream).await?;
    let mut resp = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dns upstream timeout",
            ));
        }
        let (n, peer) = tokio::time::timeout(remain, sock.recv_from(&mut resp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns upstream timeout"))??;
        // 严格校验响应源地址与 tx_id，防止伪造 UDP 响应投毒。
        if peer != upstream || n < 12 {
            continue;
        }
        if u16::from_be_bytes([resp[0], resp[1]]) != expected_tx_id {
            continue;
        }
        resp.truncate(n);
        return Ok(resp);
    }
}

/// 通过 RFC 1035 TCP 2 字节大端长度前缀转发 DNS 查询（仅回环实验环境）。
pub async fn forward_tcp_dns(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    ensure_loopback(upstream)?;
    if query.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dns query exceeds tcp frame limit",
        ));
    }
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(upstream).await?;
        let _ = stream.set_nodelay(true);
        exchange_len_prefixed_dns(&mut stream, query, expected_tx_id).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp dns upstream timeout"))?
}

async fn exchange_len_prefixed_dns<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    query: &[u8],
    expected_tx_id: u16,
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dns query too large"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns tcp response too short",
        ));
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    validate_dns_response(&resp, expected_tx_id)?;
    Ok(resp)
}

fn parse_dot_target(target: &str) -> io::Result<(SocketAddr, String)> {
    let trimmed = target.strip_prefix("tls://").unwrap_or(target);
    let (addr_part, sni_override) = match trimmed.split_once('#') {
        Some((a, s)) => (a, Some(s)),
        None => (trimmed, None),
    };
    let addr = addr_part
        .parse::<SocketAddr>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoT addr"))?;
    let sni = sni_override
        .map(str::to_owned)
        .unwrap_or_else(|| addr.ip().to_string());
    Ok((addr, sni))
}

/// 通过 RFC 7858 DNS-over-TLS（2 字节长度前缀）转发查询（仅回环实验环境）。
pub async fn forward_dot_dns_with_tls(
    query: &[u8],
    expected_tx_id: u16,
    target: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<Vec<u8>> {
    let (upstream, sni) = parse_dot_target(target)?;
    ensure_loopback(upstream)?;
    let server_name = ServerName::try_from(sni)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoT server name"))?;
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(upstream).await?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector.connect(server_name, tcp).await?;
        exchange_len_prefixed_dns(&mut tls, query, expected_tx_id).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dot dns upstream timeout"))?
}

fn parse_doh_url(url: &str) -> io::Result<(SocketAddr, String, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DoH url must be https://"))?;
    let (without_frag, sni_override) = match rest.split_once('#') {
        Some((main, frag)) => (main, Some(frag)),
        None => (rest, None),
    };
    let (authority, path) = match without_frag.find('/') {
        Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
        None => (without_frag, "/dns-query"),
    };
    let addr = authority
        .parse::<SocketAddr>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH authority addr"))?;
    let sni = sni_override
        .map(str::to_owned)
        .unwrap_or_else(|| addr.ip().to_string());
    Ok((addr, sni, path.to_owned()))
}

/// 通过 RFC 8484 DNS-over-HTTPS（POST `application/dns-message`）转发查询（仅回环实验环境）。
pub async fn forward_doh_dns_with_tls(
    query: &[u8],
    expected_tx_id: u16,
    url: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<Vec<u8>> {
    let (upstream, sni, path) = parse_doh_url(url)?;
    ensure_loopback(upstream)?;
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH server name"))?;
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(upstream).await?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector.connect(server_name, tcp).await?;

        let req_head = format!(
            "POST {path} HTTP/1.1\r\nHost: {sni}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            query.len()
        );
        tls.write_all(req_head.as_bytes()).await?;
        tls.write_all(query).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(2048);
        let mut chunk = [0u8; 4096];
        loop {
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_DNS_MESSAGE_BYTES + 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "doh response too large",
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid doh http header"))?;
        let head_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 doh header"))?;
        let status_line = head_str.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
            return Err(io::Error::other(format!(
                "doh upstream status: {status_line}"
            )));
        }
        let body = &raw[header_end + 4..];
        let is_chunked = head_str.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let out = if is_chunked {
            decode_http_chunked(body, MAX_DNS_MESSAGE_BYTES)?
        } else {
            let mut buf = body.to_vec();
            if let Some(cl_line) = head_str
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            {
                if let Some(val) = cl_line.split_once(':').map(|(_, v)| v.trim()) {
                    if let Ok(cl) = val.parse::<usize>() {
                        if cl > MAX_DNS_MESSAGE_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "doh content-length exceeds limit",
                            ));
                        }
                        if buf.len() < cl {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated doh body",
                            ));
                        }
                        buf.truncate(cl);
                    }
                }
            }
            buf
        };
        validate_dns_response(&out, expected_tx_id)?;
        Ok(out)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "doh dns upstream timeout"))?
}

fn decode_http_chunked(input: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        let rest = input
            .get(off..)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk"))?;
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing chunk size crlf"))?;
        let size_line = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size hex"))?;
        off += crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked doh body exceeds limit",
            ));
        }
        let chunk = input
            .get(off..off + chunk_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk data"))?;
        out.extend_from_slice(chunk);
        off += chunk_len;
        if input.get(off..off + 2) != Some(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing chunk trailing crlf",
            ));
        }
        off += 2;
    }
}

/// 计算 Question 段结束偏移（紧跟 Header 12B 之后）。
fn question_end_offset(pkt: &[u8]) -> Option<usize> {
    let mut off = 12usize;
    loop {
        let len = *pkt.get(off)? as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || off + len > pkt.len() {
            return None;
        }
        off += len;
    }
    let end = off + 4; // QTYPE(2) + QCLASS(2)
    (end <= pkt.len()).then_some(end)
}

fn build_ip_response(query: &[u8], tx_id: u16, rdata: &[u8]) -> Vec<u8> {
    let q_end = question_end_offset(query).unwrap_or(query.len());
    let qtype = if rdata.len() == 4 { 1u16 } else { 28u16 };
    let mut out = Vec::with_capacity(q_end + 16 + rdata.len());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[12..q_end]);
    // Answer: pointer to offset 12 (0xC00C)
    out.extend_from_slice(&0xc00cu16.to_be_bytes());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&1u32.to_be_bytes()); // TTL = 1s (FakeIP friendly)
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn build_empty_noerror(query: &[u8], tx_id: u16) -> Vec<u8> {
    build_rcode_response(query, tx_id, 0)
}

fn build_rcode_response(query: &[u8], tx_id: u16, rcode: u8) -> Vec<u8> {
    let q_end = question_end_offset(query).unwrap_or(query.len());
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&tx_id.to_be_bytes());
    let flags = 0x8180u16 | (rcode as u16 & 0x0f);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[12..q_end]);
    out
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;

    #[tokio::test]
    async fn lab_dns_rejects_public_listener_and_upstream() {
        for addr in ["0.0.0.0:0", "[::]:0"] {
            let cfg = SplitDnsConfig {
                nameservers: Vec::new(),
                fallback: Vec::new(),
                nameserver_policy: Default::default(),
                fake_ip_filter: Vec::new(),
            };
            let pool = Arc::new(RwLock::new(DualStackFakeIpPool::new(8)));
            match SplitDnsServer::bind(addr.parse().unwrap(), cfg, pool, None).await {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
                Ok(_) => panic!("non-loopback listener allowed"),
            }
        }
        let result = forward_udp_dns(
            &[],
            0,
            "192.0.2.1:53".parse().unwrap(),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
