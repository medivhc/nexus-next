//! 单二进制 443 复用无状态中继入口（`nexus-relay`，R403 / F403-3）。
//!
//! 用法：`nexus-relay [bind_addr]`（默认 `127.0.0.1:443`，仅本机实验；禁止对外暴露）。

use std::net::SocketAddr;

use nexus_mesh::relay::RelayServer;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr_str = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:443".to_string());
    let bind_addr: SocketAddr = addr_str.parse()?;
    let server = RelayServer::start(bind_addr).await?;
    eprintln!(
        "EXPERIMENTAL (unauthenticated, local-only): nexus-relay listening on UDP {} and TCP/TLS+WSS {}",
        server.udp_addr(),
        server.tcp_addr()
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}
