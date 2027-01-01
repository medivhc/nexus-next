//! 本地 UDP 分流 DNS 服务（R406 / F406-3）。
//!
//! 关键特性：
//! - `A` / `AAAA` 查询（未命中 `fake-ip-filter` 且非 `.internal`）立即返回双栈 FakeIPv4/FakeIPv6；
//! - `.internal` 查询优先走网内 MagicDNS 回调；
//! - `HTTPS`(65) / `SVCB`(64) / `SRV`(33) / `TXT`(16) / `MX`(15) / `CNAME`(5) 等全记录类型
//!   与 `fake-ip-filter` 域名完整透传至上游 UDP / TCP / DoT / DoH / DoQ (RFC 9250) DNS，
//!   **绝不静默丢弃非 A/AAAA 记录**。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nexus_proxy_core::dns::{
    parse_dns_question, plan_dns_query, DnsQueryAction, DnsRecordType, DnsUpstream,
    DualStackFakeIpPool, SplitDnsConfig,
};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio_rustls::TlsConnector;

use crate::quic_transport::{connect_strict_quic, ensure_ring_crypto_provider, QuicClientOptions};

const MAX_INFLIGHT_DNS_QUERIES: usize = 256;
const MAX_DNS_MESSAGE_BYTES: usize = 65535;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const DOQ_NO_ERROR: u32 = 0;

/// 可注入的网内 `.internal` MagicDNS 解析回调。
pub type MagicDnsResolver =
    Arc<dyn Fn(&str, DnsRecordType) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> + Send + Sync>;

/// 上游 DNS 访问策略：默认仅允许回环（保证单测/实验隔离），生产可按需放开严格 TLS 加密上游。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsUpstreamPolicy {
    /// 仅允许回环上游地址（默认，保持历史测试与安全隔离兼容）。
    #[default]
    LoopbackOnly,
    /// 允许非回环的严格 TLS 加密上游（DoH / DoT / DoQ），明文 UDP / TCP 仍仅限回环。
    StrictTlsEncrypted,
    /// 允许任意上游地址（包含非回环 UDP / TCP）。
    AllowAll,
}

impl DnsUpstreamPolicy {
    pub fn ensure_allowed(self, addr: SocketAddr, encrypted: bool) -> io::Result<()> {
        match self {
            Self::LoopbackOnly => ensure_loopback(addr),
            Self::StrictTlsEncrypted => {
                if encrypted || addr.ip().is_loopback() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "plaintext DNS upstream requires loopback under StrictTlsEncrypted policy",
                    ))
                }
            }
            Self::AllowAll => Ok(()),
        }
    }
}

/// 单进程本地 UDP 分流 DNS 服务器。
pub struct SplitDnsServer {
    listen_addr: SocketAddr,
    cfg: Arc<SplitDnsConfig>,
    pool: Arc<RwLock<DualStackFakeIpPool>>,
    magic_dns: Option<MagicDnsResolver>,
    policy: DnsUpstreamPolicy,
    extra_roots: Arc<Vec<CertificateDer<'static>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl SplitDnsServer {
    /// 以默认回环上游策略启动本地分流 DNS 服务（保持既有调用签名 100% 兼容）。
    pub async fn bind(
        bind_addr: SocketAddr,
        cfg: SplitDnsConfig,
        pool: Arc<RwLock<DualStackFakeIpPool>>,
        magic_dns: Option<MagicDnsResolver>,
    ) -> io::Result<Self> {
        Self::bind_with_policy(
            bind_addr,
            cfg,
            pool,
            magic_dns,
            DnsUpstreamPolicy::LoopbackOnly,
            Vec::new(),
        )
        .await
    }

    /// 以显式上游访问策略与可选附加受信任 CA 根证书启动本地分流 DNS 服务。
    pub async fn bind_with_policy(
        bind_addr: SocketAddr,
        cfg: SplitDnsConfig,
        pool: Arc<RwLock<DualStackFakeIpPool>>,
        magic_dns: Option<MagicDnsResolver>,
        policy: DnsUpstreamPolicy,
        extra_roots: Vec<CertificateDer<'static>>,
    ) -> io::Result<Self> {
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DNS listener requires loopback",
            ));
        }
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let listen_addr = socket.local_addr()?;
        let cfg = Arc::new(cfg);
        let extra_roots = Arc::new(extra_roots);
        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let sock_loop = Arc::clone(&socket);
        let cfg_loop = Arc::clone(&cfg);
        let pool_loop = Arc::clone(&pool);
        let magic_loop = magic_dns.clone();
        let roots_loop = Arc::clone(&extra_roots);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let recv_res = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = sock_loop.recv_from(&mut buf) => res,
                };
                let Ok((n, peer)) = recv_res else {
                    break;
                };
                let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                    // 并发上限已满：主动丢弃超量 UDP 查询，防止无界任务放大 OOM。
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock = Arc::clone(&sock_loop);
                let cfg = Arc::clone(&cfg_loop);
                let pool = Arc::clone(&pool_loop);
                let magic = magic_loop.clone();
                let roots = Arc::clone(&roots_loop);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(resp) =
                        handle_dns_query(&query, &cfg, &pool, magic.as_ref(), policy, &roots).await
                    {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        });

        Ok(Self {
            listen_addr,
            cfg,
            pool,
            magic_dns,
            policy,
            extra_roots,
            shutdown_tx,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn pool(&self) -> &Arc<RwLock<DualStackFakeIpPool>> {
        &self.pool
    }

    /// 优雅关闭本地 UDP DNS 监听循环。
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 直接处理原始 DNS 查询报文（供 TUN / FakeIP 直连拦截复用，无需额外 UDP 回环往返）。
    pub async fn handle_query_bytes(&self, query: &[u8]) -> Option<Vec<u8>> {
        handle_dns_query(
            query,
            &self.cfg,
            &self.pool,
            self.magic_dns.as_ref(),
            self.policy,
            &self.extra_roots,
        )
        .await
    }
}

impl Drop for SplitDnsServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_dns_query(
    query: &[u8],
    cfg: &SplitDnsConfig,
    pool: &Arc<RwLock<DualStackFakeIpPool>>,
    magic_dns: Option<&MagicDnsResolver>,
    policy: DnsUpstreamPolicy,
    extra_roots: &[CertificateDer<'static>],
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
                if let Ok(resp) = forward_to_upstream(
                    query,
                    q.tx_id,
                    up,
                    DNS_UPSTREAM_TIMEOUT,
                    policy,
                    extra_roots,
                )
                .await
                {
                    return Some(resp);
                }
            }
            for up in &cfg.fallback {
                if let Ok(resp) = forward_to_upstream(
                    query,
                    q.tx_id,
                    up,
                    DNS_UPSTREAM_TIMEOUT,
                    policy,
                    extra_roots,
                )
                .await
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
    policy: DnsUpstreamPolicy,
    extra_roots: &[CertificateDer<'static>],
) -> io::Result<Vec<u8>> {
    match upstream {
        DnsUpstream::Udp(addr_str) => {
            let (host, port, _) = parse_host_port_sni(addr_str, 53)?;
            let addr = resolve_upstream_addr(&host, port, timeout).await?;
            forward_udp_dns_with_policy(query, expected_tx_id, addr, timeout, policy).await
        }
        DnsUpstream::Tcp(addr_str) => {
            let (host, port, _) = parse_host_port_sni(addr_str, 53)?;
            let addr = resolve_upstream_addr(&host, port, timeout).await?;
            forward_tcp_dns_with_policy(query, expected_tx_id, addr, timeout, policy).await
        }
        DnsUpstream::DoT(target) => {
            let tls_cfg = build_strict_dns_tls_config(extra_roots)?;
            forward_dot_dns_with_policy(query, expected_tx_id, target, timeout, tls_cfg, policy)
                .await
        }
        DnsUpstream::DoH(url) => {
            let tls_cfg = build_strict_dns_tls_config(extra_roots)?;
            forward_doh_dns_with_policy(query, expected_tx_id, url, timeout, tls_cfg, policy).await
        }
        DnsUpstream::DoQ(target) => {
            forward_doq_dns(query, expected_tx_id, target, timeout, policy, extra_roots).await
        }
    }
}

fn build_strict_dns_tls_config(
    extra_roots: &[CertificateDer<'static>],
) -> io::Result<Arc<rustls::ClientConfig>> {
    ensure_ring_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid extra root certificate for dns tls",
            )
        })?;
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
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

/// 解析 `host[:port][#sni]`（支持 IPv4、`[IPv6]:port` 与域名），返回 `(host, port, sni)`。
fn parse_host_port_sni(raw: &str, default_port: u16) -> io::Result<(String, u16, String)> {
    let (addr_part, sni_override) = match raw.split_once('#') {
        Some((a, s)) => (a.trim(), Some(s.trim())),
        None => (raw.trim(), None),
    };
    if addr_part.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty dns upstream target",
        ));
    }
    let (host, port) = if let Some(rest) = addr_part.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bracketed ipv6 dns upstream",
            ));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid dns upstream port")
            })?
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid dns upstream authority",
            ));
        };
        (ip_part.to_string(), port)
    } else if let Ok(sa) = addr_part.parse::<SocketAddr>() {
        (sa.ip().to_string(), sa.port())
    } else if let Ok(ip) = addr_part.parse::<IpAddr>() {
        (ip.to_string(), default_port)
    } else if let Some((h, p_str)) = addr_part.rsplit_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid dns upstream port")
        })?;
        (h.to_string(), port)
    } else {
        (addr_part.to_string(), default_port)
    };

    if host.is_empty()
        || port == 0
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid dns upstream host or port",
        ));
    }
    let sni = match sni_override {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => host.clone(),
    };
    Ok((host, port, sni))
}

async fn resolve_upstream_addr(host: &str, port: u16, timeout: Duration) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns upstream resolve timed out"))??;
    resolved
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dns upstream host unresolved"))
}

#[cfg(test)]
async fn forward_udp_dns(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    forward_udp_dns_with_policy(
        query,
        expected_tx_id,
        upstream,
        timeout,
        DnsUpstreamPolicy::LoopbackOnly,
    )
    .await
}

async fn forward_udp_dns_with_policy(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
    policy: DnsUpstreamPolicy,
) -> io::Result<Vec<u8>> {
    policy.ensure_allowed(upstream, false)?;
    let bind: SocketAddr = match upstream.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => "127.0.0.1:0".parse().expect("valid v4 bind"),
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("valid v4 bind"),
        IpAddr::V6(v6) if v6.is_loopback() => "[::1]:0".parse().expect("valid v6 bind"),
        IpAddr::V6(_) => "[::]:0".parse().expect("valid v6 bind"),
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

/// 通过 RFC 1035 TCP 2 字节大端长度前缀转发 DNS 查询（默认仅回环）。
pub async fn forward_tcp_dns(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    forward_tcp_dns_with_policy(
        query,
        expected_tx_id,
        upstream,
        timeout,
        DnsUpstreamPolicy::LoopbackOnly,
    )
    .await
}

async fn forward_tcp_dns_with_policy(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
    policy: DnsUpstreamPolicy,
) -> io::Result<Vec<u8>> {
    policy.ensure_allowed(upstream, false)?;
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

fn parse_dot_target(target: &str) -> io::Result<(String, u16, String)> {
    let trimmed = target.strip_prefix("tls://").unwrap_or(target);
    parse_host_port_sni(trimmed, 853)
}

/// 通过 RFC 7858 DNS-over-TLS（2 字节长度前缀）转发查询（默认回环策略，保持既有签名）。
pub async fn forward_dot_dns_with_tls(
    query: &[u8],
    expected_tx_id: u16,
    target: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<Vec<u8>> {
    forward_dot_dns_with_policy(
        query,
        expected_tx_id,
        target,
        timeout,
        tls_config,
        DnsUpstreamPolicy::LoopbackOnly,
    )
    .await
}

async fn forward_dot_dns_with_policy(
    query: &[u8],
    expected_tx_id: u16,
    target: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
    policy: DnsUpstreamPolicy,
) -> io::Result<Vec<u8>> {
    let (host, port, sni) = parse_dot_target(target)?;
    let server_name = ServerName::try_from(sni)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoT server name"))?;
    let deadline = tokio::time::Instant::now() + timeout;
    let upstream = resolve_upstream_addr(&host, port, timeout).await?;
    policy.ensure_allowed(upstream, true)?;
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "dot dns upstream timeout",
        ));
    }
    tokio::time::timeout(remain, async {
        let tcp = TcpStream::connect(upstream).await?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector.connect(server_name, tcp).await?;
        exchange_len_prefixed_dns(&mut tls, query, expected_tx_id).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dot dns upstream timeout"))?
}

fn parse_doh_url(url: &str) -> io::Result<(String, u16, String, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DoH url must be https://"))?;
    let (without_frag, sni_override) = match rest.split_once('#') {
        Some((main, frag)) => (main, Some(frag.trim())),
        None => (rest, None),
    };
    let (authority, path) = match without_frag.find('/') {
        Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
        None => (without_frag, "/dns-query"),
    };
    let (host, port, default_sni) = parse_host_port_sni(authority, 443)?;
    let sni = match sni_override {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => default_sni,
    };
    Ok((host, port, sni, path.to_owned()))
}

/// 通过 RFC 8484 DNS-over-HTTPS（POST `application/dns-message`）转发查询（默认回环策略，保持既有签名）。
pub async fn forward_doh_dns_with_tls(
    query: &[u8],
    expected_tx_id: u16,
    url: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<Vec<u8>> {
    forward_doh_dns_with_policy(
        query,
        expected_tx_id,
        url,
        timeout,
        tls_config,
        DnsUpstreamPolicy::LoopbackOnly,
    )
    .await
}

async fn forward_doh_dns_with_policy(
    query: &[u8],
    expected_tx_id: u16,
    url: &str,
    timeout: Duration,
    tls_config: Arc<rustls::ClientConfig>,
    policy: DnsUpstreamPolicy,
) -> io::Result<Vec<u8>> {
    let (host, port, sni, path) = parse_doh_url(url)?;
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH server name"))?;
    let deadline = tokio::time::Instant::now() + timeout;
    let upstream = resolve_upstream_addr(&host, port, timeout).await?;
    policy.ensure_allowed(upstream, true)?;
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "doh dns upstream timeout",
        ));
    }
    tokio::time::timeout(remain, async {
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
            return Err(io::Error::other("doh upstream returned non-200 status"));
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

fn parse_doq_target(target: &str) -> io::Result<(String, u16, String)> {
    let trimmed = target.strip_prefix("quic://").unwrap_or(target);
    parse_host_port_sni(trimmed, 853)
}

/// 通过 RFC 9250 DNS-over-QUIC（ALPN `doq`，2 字节大端长度前缀，wire `tx_id = 0`）转发 DNS 查询。
pub async fn forward_doq_dns(
    query: &[u8],
    expected_tx_id: u16,
    target: &str,
    timeout: Duration,
    policy: DnsUpstreamPolicy,
    extra_roots: &[CertificateDer<'static>],
) -> io::Result<Vec<u8>> {
    if query.len() < 12 || query.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid doq dns query length",
        ));
    }
    let (host, port, sni) = parse_doq_target(target)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let upstream = resolve_upstream_addr(&host, port, timeout).await?;
    policy.ensure_allowed(upstream, true)?;

    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "doq dns upstream timeout",
        ));
    }

    let opts = QuicClientOptions {
        alpn_protocols: vec![b"doq".to_vec()],
        extra_roots: extra_roots.to_vec(),
        cert_sha256_pin: None,
        allow_insecure_tls: false,
        enable_datagrams: false,
        congestion_factory: None,
        keep_alive: None,
        disable_gso: false,
    };

    let (endpoint, conn) = connect_strict_quic(upstream, &sni, &opts, None, remain).await?;
    let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remain.is_zero() {
        conn.close(DOQ_NO_ERROR.into(), b"");
        endpoint.close(DOQ_NO_ERROR.into(), b"");
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "doq dns upstream timeout",
        ));
    }

    let res = tokio::time::timeout(remain, async {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "doq open_bi failed"))?;

        // RFC 9250 §4.2.1: client MUST set Message ID to 0 on the wire.
        let mut wire_query = query.to_vec();
        wire_query[0] = 0;
        wire_query[1] = 0;
        let qlen = u16::try_from(wire_query.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "doq query too large"))?;
        send.write_all(&qlen.to_be_bytes()).await?;
        send.write_all(&wire_query).await?;
        send.finish()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "doq stream finish failed"))?;

        let mut hdr = [0u8; 2];
        AsyncReadExt::read_exact(&mut recv, &mut hdr).await?;
        let resp_len = u16::from_be_bytes(hdr) as usize;
        if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&resp_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid doq response length",
            ));
        }
        let mut resp = vec![0u8; resp_len];
        AsyncReadExt::read_exact(&mut recv, &mut resp).await?;
        if u16::from_be_bytes([resp[0], resp[1]]) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "doq response wire tx_id must be 0",
            ));
        }
        resp[0..2].copy_from_slice(&expected_tx_id.to_be_bytes());
        Ok(resp)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "doq dns upstream timeout"))?;

    conn.close(DOQ_NO_ERROR.into(), b"");
    endpoint.close(DOQ_NO_ERROR.into(), b"");
    res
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

    #[test]
    fn upstream_policy_enforces_encrypted_vs_plaintext_rules() {
        let public_addr: SocketAddr = "192.0.2.1:853".parse().unwrap();
        let loopback_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
        assert!(DnsUpstreamPolicy::LoopbackOnly
            .ensure_allowed(public_addr, true)
            .is_err());
        assert!(DnsUpstreamPolicy::LoopbackOnly
            .ensure_allowed(loopback_addr, false)
            .is_ok());
        assert!(DnsUpstreamPolicy::StrictTlsEncrypted
            .ensure_allowed(public_addr, true)
            .is_ok());
        assert!(DnsUpstreamPolicy::StrictTlsEncrypted
            .ensure_allowed(public_addr, false)
            .is_err());
        assert!(DnsUpstreamPolicy::AllowAll
            .ensure_allowed(public_addr, false)
            .is_ok());
    }
}
