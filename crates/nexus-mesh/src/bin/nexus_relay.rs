//! 单二进制 443 复用无状态中继入口（`nexus-relay`，R403 / F403-3）。
//!
//! 用法：`nexus-relay [bind_addr]`（默认 `0.0.0.0:443`）。

use std::net::SocketAddr;

use nexus_mesh::relay::RelayServer;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr_str = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:443".to_string());
    let bind_addr: SocketAddr = addr_str.parse()?;
    let server = RelayServer::start(bind_addr).await?;
    eprintln!(
        "nexus-relay listening on UDP {} and TCP/TLS+WSS {}",
        server.udp_addr(),
        server.tcp_addr()
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}
