//! LAN Gateway 的局域网广播（R135）：网关定期在局域网里广播自己的票据，新设备 `nexus join --via lan`
//! 收听一次就知道经谁入网。广播只是方便：票据里的节点标识由 QUIC 握手验证，入网仍然要管理设备批准，
//! 新设备也只接受包含这个网关的名册。

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const MAGIC: &str = "NEXUS-GATEWAY/1";
pub const DEFAULT_PORT: u16 = 3341;
const EVERY: Duration = Duration::from_secs(2);

fn port() -> u16 {
    std::env::var("NEXUS_GATEWAY_BEACON_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_PORT)
}

fn payload(name: &str, ticket: &str) -> String {
    format!("{MAGIC} {name} {ticket}")
}

fn parse(data: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(data).ok()?;
    let mut parts = text.split(' ');
    if parts.next()? != MAGIC {
        return None;
    }
    let name = parts.next()?.to_string();
    let ticket = parts.next()?.to_string();
    Some((name, ticket))
}

/// 网关：广播用的套接字。
pub async fn sender() -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.set_broadcast(true)?;
    Ok(sock)
}

/// 网关：广播一次票据（局域网广播地址，再加本机回环，同一台机器上的测试和多实例也收得到）。
pub async fn announce(sock: &UdpSocket, name: &str, ticket: &str) {
    let msg = payload(name, ticket);
    let port = port();
    let _ = sock.send_to(msg.as_bytes(), SocketAddr::from((Ipv4Addr::BROADCAST, port))).await;
    let _ = sock.send_to(msg.as_bytes(), SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await;
}

/// 广播间隔。
pub const EVERY_BEACON: Duration = EVERY;

/// 新设备：收听 `wait` 这么久，返回第一个网关的票据。
pub async fn listen(wait: Duration) -> io::Result<Option<String>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port())).await?;
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Err(_) => return Ok(None),
            Ok(Err(e)) => return Err(e),
            Ok(Ok((n, _))) => {
                if let Some((_, ticket)) = parse(&buf[..n]) {
                    return Ok(Some(ticket));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // covers: R135
    use super::*;

    #[test]
    fn beacon_round_trips_and_ignores_noise() {
        let p = payload("gw", "nxgw1-ab@hint");
        assert_eq!(parse(p.as_bytes()), Some(("gw".into(), "nxgw1-ab@hint".into())));
        assert_eq!(parse(b"hello"), None);
    }
}
