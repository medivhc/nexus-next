//! QUIC RFC 9221 不可靠 Datagram 传输（零队头阻塞，R401 / R412）。
//!
//! 复用工作区已锁定的 `noq` 1.4 QUIC 协议栈，仅通过 `send_datagram` / `read_datagram`
//! 承载 Mesh v2 帧，彻底规避旧实现用可靠流发 UDP 造成的队头阻塞。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use noq::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use noq::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};

use crate::tls::{ensure_crypto_provider, generate_ephemeral_cert, make_client_config, ALPN_QUIC};

/// 构造启用 RFC 9221 Datagram 的 `noq::TransportConfig`。
fn datagram_transport_config() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    t.datagram_send_buffer_size(2 * 1024 * 1024);
    Arc::new(t)
}

/// 创建服务端 + 客户端双角色 QUIC Datagram 端点。
pub fn bind_quic_endpoint(bind_addr: SocketAddr) -> io::Result<Endpoint> {
    ensure_crypto_provider();
    let (certs, key) =
        generate_ephemeral_cert(&["nexus.mesh.v2", "localhost"]).map_err(io::Error::other)?;

    let mut rustls_server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::other(format!("quic rustls server: {e}")))?;
    rustls_server.alpn_protocols = vec![ALPN_QUIC.to_vec()];
    let quic_server = QuicServerConfig::try_from(rustls_server)
        .map_err(|e| io::Error::other(format!("quic server config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
    server_cfg.transport_config(datagram_transport_config());

    let rustls_client = make_client_config(vec![ALPN_QUIC.to_vec()]);
    let quic_client = QuicClientConfig::try_from(rustls_client)
        .map_err(|e| io::Error::other(format!("quic client config: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(datagram_transport_config());

    let endpoint = Endpoint::server(server_cfg, bind_addr)?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

/// 面向单条 QUIC 连接的 RFC 9221 Datagram 链路（`Send + Sync`）。
#[derive(Clone)]
pub struct QuicDatagramLink {
    conn: Connection,
}

impl QuicDatagramLink {
    pub fn new(conn: Connection) -> Self {
        Self { conn }
    }

    pub async fn connect(endpoint: &Endpoint, remote: SocketAddr) -> io::Result<Self> {
        let connecting = endpoint
            .connect(remote, "nexus.mesh.v2")
            .map_err(|e| io::Error::other(format!("quic connect init: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| io::Error::other(format!("quic connect handshake: {e}")))?;
        Ok(Self { conn })
    }

    pub async fn accept(endpoint: &Endpoint) -> io::Result<Self> {
        let incoming = endpoint
            .accept()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quic endpoint closed"))?;
        let conn = incoming
            .await
            .map_err(|e| io::Error::other(format!("quic accept handshake: {e}")))?;
        Ok(Self { conn })
    }

    pub fn send_datagram(&self, frame: Vec<u8>) -> io::Result<()> {
        self.conn
            .send_datagram(Bytes::from(frame))
            .map_err(|e| io::Error::other(format!("quic send_datagram: {e}")))
    }

    pub async fn recv_datagram(&self) -> io::Result<Vec<u8>> {
        let b = self
            .conn
            .read_datagram()
            .await
            .map_err(|e| io::Error::other(format!("quic read_datagram: {e}")))?;
        Ok(b.to_vec())
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"bye");
    }
}
