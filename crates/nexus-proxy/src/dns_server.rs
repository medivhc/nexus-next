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
use tokio::net::UdpSocket;
use tokio::sync::{RwLock, Semaphore};

const MAX_INFLIGHT_DNS_QUERIES: usize = 256;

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
                if let DnsUpstream::Udp(addr_str) = up {
                    if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                        if let Ok(resp) =
                            forward_udp_dns(query, q.tx_id, addr, Duration::from_secs(2)).await
                        {
                            return Some(resp);
                        }
                    }
                }
            }
            for up in &cfg.fallback {
                if let DnsUpstream::Udp(addr_str) = up {
                    if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                        if let Ok(resp) =
                            forward_udp_dns(query, q.tx_id, addr, Duration::from_secs(2)).await
                        {
                            return Some(resp);
                        }
                    }
                }
            }
            Some(build_rcode_response(query, q.tx_id, 2)) // SERVFAIL
        }
    }
}

async fn forward_udp_dns(
    query: &[u8],
    expected_tx_id: u16,
    upstream: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    if !upstream.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "experimental DNS upstream requires loopback",
        ));
    }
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
        let result = forward_udp_dns(&[], 0, "192.0.2.1:53".parse().unwrap(), Duration::from_secs(1)).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
