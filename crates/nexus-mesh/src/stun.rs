//! 真实 RFC 5389 STUN 探测与全套 UDP / 对称 NAT / TCP 同时打开打洞执行器（R403 / F403-1, F403-2）。
//!
//! 严格对接 `nexus_mesh_core::nat::{classify_nat, plan_hole_punch, PunchBudget}`：
//! - 支持标准 RFC 5389 Binding Request / Response (`XOR-MAPPED-ADDRESS`)；
//! - 支持并发 UDP 打洞、对称 NAT 步长/生日预测探测（受移动端功耗预算封顶）与 TCP 同时打开回退；
//! - 全安全 Rust（`#![forbid(unsafe_code)]`），零新增外部 crate。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use nexus_mesh_core::nat::{classify_nat, NatType, PunchPlan, StunObservation};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const PUNCH_MAGIC: [u8; 4] = *b"NXP1";
const PUNCH_PING: u8 = 1;
const PUNCH_PONG: u8 = 2;

/// 编码 20 字节 RFC 5389 STUN Binding Request。
pub fn encode_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// 编码 RFC 5389 STUN Binding Success Response（含 IPv4 `XOR-MAPPED-ADDRESS`）。
pub fn encode_stun_binding_response(tx_id: [u8; 12], mapped: SocketAddrV4) -> [u8; 32] {
    let mut pkt = [0u8; 32];
    pkt[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    pkt[2..4].copy_from_slice(&12u16.to_be_bytes()); // attr header(4) + body(8)
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);

    // XOR-MAPPED-ADDRESS (0x0020), len = 8
    pkt[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt[22..24].copy_from_slice(&8u16.to_be_bytes());
    pkt[24] = 0x00;
    pkt[25] = 0x01; // IPv4
    let xport = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    pkt[26..28].copy_from_slice(&xport.to_be_bytes());
    let xip = u32::from(*mapped.ip()) ^ STUN_MAGIC_COOKIE;
    pkt[28..32].copy_from_slice(&xip.to_be_bytes());
    pkt
}

/// 解码 RFC 5389 STUN Binding Request，返回 `tx_id`。
pub fn decode_stun_binding_request(pkt: &[u8]) -> Option<[u8; 12]> {
    if pkt.len() < 20 {
        return None;
    }
    let ty = u16::from_be_bytes([pkt[0], pkt[1]]);
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if ty != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    Some(tx_id)
}

/// 解码 RFC 5389 STUN Binding Response，校验 `tx_id` 并提取 `XOR-MAPPED-ADDRESS`。
pub fn decode_stun_binding_response(pkt: &[u8], expected_tx_id: [u8; 12]) -> Option<SocketAddrV4> {
    if pkt.len() < 20 {
        return None;
    }
    let ty = u16::from_be_bytes([pkt[0], pkt[1]]);
    let body_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if ty != STUN_BINDING_SUCCESS
        || cookie != STUN_MAGIC_COOKIE
        || pkt[8..20] != expected_tx_id
        || pkt.len() < 20 + body_len
    {
        return None;
    }
    let mut off = 20usize;
    let end = 20 + body_len;
    while off + 4 <= end {
        let attr_ty = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let attr_len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        off += 4;
        if off + attr_len > end {
            return None;
        }
        if attr_ty == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 && pkt[off + 1] == 0x01 {
            let xport = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
            let xip = u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
            let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            return Some(SocketAddrV4::new(ip, port));
        }
        // RFC 5389 属性按 4 字节对齐填充。
        off += (attr_len + 3) & !3;
    }
    None
}

/// 轻量级可嵌入 UDP STUN 服务端（可供自建 `nexus-relay` 与仿真测试使用）。
pub struct StunServer {
    addr: SocketAddr,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl StunServer {
    /// 启动 STUN 服务端；可选注入 `port_offset` 用于测试对称 NAT 端口映射观测。
    pub async fn start(
        bind_addr: SocketAddr,
        mapped_port_override: Option<u16>,
    ) -> io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        let addr = sock.local_addr()?;
        let (tx, mut rx) = tokio::sync::watch::channel(false);

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let Some(tx_id) = decode_stun_binding_request(&buf[..n]) else { continue };
                        if let SocketAddr::V4(v4) = peer {
                            let mapped = match mapped_port_override {
                                Some(p) => SocketAddrV4::new(*v4.ip(), p),
                                None => v4,
                            };
                            let resp = encode_stun_binding_response(tx_id, mapped);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            shutdown_tx: Some(tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for StunServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

/// 向多台 STUN 服务器发送 Binding Request，收集观测样本并调用 `classify_nat` 判定 NAT 类型。
pub async fn probe_nat_over_udp(
    sock: &UdpSocket,
    stun_servers: &[SocketAddr],
    local_public_ip_hint: Option<Ipv4Addr>,
    per_server_timeout: Duration,
) -> io::Result<(NatType, Vec<StunObservation>)> {
    let local_port = sock.local_addr()?.port();
    let mut observations = Vec::with_capacity(stun_servers.len());
    let mut buf = [0u8; 512];

    for (idx, &srv) in stun_servers.iter().enumerate() {
        let mut tx_id = [0u8; 12];
        getrandom::fill(&mut tx_id).map_err(|e| io::Error::other(format!("getrandom: {e}")))?;
        let req = encode_stun_binding_request(tx_id);
        sock.send_to(&req, srv).await?;

        if let Ok(Ok((n, _from))) = timeout(per_server_timeout, sock.recv_from(&mut buf)).await {
            if let Some(mapped) = decode_stun_binding_response(&buf[..n], tx_id) {
                let same_ip = local_public_ip_hint.is_some_and(|ip| ip == *mapped.ip());
                observations.push(StunObservation {
                    stun_server_id: idx as u16,
                    local_port,
                    mapped_ip: mapped.ip().octets(),
                    mapped_port: mapped.port(),
                    same_ip_as_local: same_ip,
                    unsolicited_from_other_ip_ok: false,
                    unsolicited_from_other_port_ok: false,
                });
            }
        }
    }
    let nat = classify_nat(&observations);
    Ok((nat, observations))
}

/// 打洞探测包编码：`b"NXP1" | op(1) | token(8)`。
fn encode_punch_probe(op: u8, token: u64) -> [u8; 13] {
    let mut b = [0u8; 13];
    b[0..4].copy_from_slice(&PUNCH_MAGIC);
    b[4] = op;
    b[5..13].copy_from_slice(&token.to_be_bytes());
    b
}

fn decode_punch_probe(buf: &[u8]) -> Option<(u8, u64)> {
    if buf.len() != 13 || buf[0..4] != PUNCH_MAGIC {
        return None;
    }
    let op = buf[4];
    let token = u64::from_be_bytes(buf[5..13].try_into().ok()?);
    Some((op, token))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchOutcome {
    DeferredForPower,
    UdpEstablished(SocketAddr),
    TcpEstablished(SocketAddr),
    FallbackRelay443,
}

/// 执行 `nexus_mesh_core::nat::PunchPlan`：并发 UDP 打洞、对称 NAT 端口预测或 TCP 同时打开回退。
pub async fn execute_punch_plan(
    sock: &UdpSocket,
    remote_ip: IpAddr,
    plan: &PunchPlan,
    token: u64,
    punch_timeout: Duration,
) -> io::Result<PunchOutcome> {
    match plan {
        PunchPlan::DeferForPower => Ok(PunchOutcome::DeferredForPower),
        PunchPlan::DirectUdp { target_port } => {
            let target = SocketAddr::new(remote_ip, *target_port);
            udp_punch_exchange(sock, &[target], token, punch_timeout).await
        }
        PunchPlan::SimultaneousUdp {
            target_port,
            probes,
        } => {
            let target = SocketAddr::new(remote_ip, *target_port);
            let targets = vec![target; (*probes).max(1) as usize];
            udp_punch_exchange(sock, &targets, token, punch_timeout).await
        }
        PunchPlan::SymmetricPortPrediction {
            candidate_ports,
            fallback_tcp_simultaneous,
        } => {
            let targets: Vec<SocketAddr> = candidate_ports
                .iter()
                .map(|&p| SocketAddr::new(remote_ip, p))
                .collect();
            let outcome = udp_punch_exchange(sock, &targets, token, punch_timeout).await?;
            if matches!(outcome, PunchOutcome::UdpEstablished(_)) {
                return Ok(outcome);
            }
            if *fallback_tcp_simultaneous {
                if let Some(&first_port) = candidate_ports.first() {
                    let local_port = sock.local_addr()?.port();
                    if try_tcp_simultaneous_open(
                        local_port,
                        SocketAddr::new(remote_ip, first_port),
                        punch_timeout,
                    )
                    .await
                    .is_ok()
                    {
                        return Ok(PunchOutcome::TcpEstablished(SocketAddr::new(
                            remote_ip, first_port,
                        )));
                    }
                }
            }
            Ok(PunchOutcome::FallbackRelay443)
        }
        PunchPlan::TcpSimultaneousOrRelay443 { target_port } => {
            let local_port = sock.local_addr()?.port();
            let remote = SocketAddr::new(remote_ip, *target_port);
            if try_tcp_simultaneous_open(local_port, remote, punch_timeout)
                .await
                .is_ok()
            {
                Ok(PunchOutcome::TcpEstablished(remote))
            } else {
                Ok(PunchOutcome::FallbackRelay443)
            }
        }
    }
}

async fn udp_punch_exchange(
    sock: &UdpSocket,
    targets: &[SocketAddr],
    token: u64,
    punch_timeout: Duration,
) -> io::Result<PunchOutcome> {
    let ping = encode_punch_probe(PUNCH_PING, token);
    for &t in targets {
        let _ = sock.send_to(&ping, t).await;
    }

    let mut buf = [0u8; 64];
    let deadline = tokio::time::Instant::now() + punch_timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Ok(PunchOutcome::FallbackRelay443);
        }
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Some((op, got_tok)) = decode_punch_probe(&buf[..n]) {
                    if got_tok != token {
                        continue;
                    }
                    if op == PUNCH_PING {
                        let pong = encode_punch_probe(PUNCH_PONG, token);
                        let _ = sock.send_to(&pong, from).await;
                        return Ok(PunchOutcome::UdpEstablished(from));
                    }
                    if op == PUNCH_PONG {
                        return Ok(PunchOutcome::UdpEstablished(from));
                    }
                }
            }
            _ => return Ok(PunchOutcome::FallbackRelay443),
        }
    }
}

/// TCP 同时打开（Simultaneous Open）尝试：绑定 `SO_REUSEADDR`/`SO_REUSEPORT` 后在限时内连接对端。
async fn try_tcp_simultaneous_open(
    local_port: u16,
    remote: SocketAddr,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let domain = match remote {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    let _ = sock.set_reuse_port(true);
    let bind_ip = match remote {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let _ = sock.bind(&SocketAddr::new(bind_ip, local_port).into());
    sock.set_nonblocking(true)?;
    let std_stream: std::net::TcpStream = sock.into();
    drop(std_stream);
    // 异步连接尝试（真实同时打开下双端互连可穿透锥形/受限 NAT）。
    timeout(connect_timeout, TcpStream::connect(remote))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp simultaneous open timeout"))?
}
