//! TCP + TLS 1.3 长度前缀帧传输（应对禁 UDP 与运营商严苛 UDP 限速，R401）。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::tls::{make_client_config, ALPN_TLS};

/// 单帧最大长度上限（24B 帧头 + 65535B 载荷 + 16B 标签 + 余量）。
pub const MAX_STREAM_FRAME_LEN: usize = 65535 + 128;

/// 向任意异步流写入 4 字节大端长度前缀帧。
pub async fn write_length_prefixed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> io::Result<()> {
    if frame.len() > MAX_STREAM_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds MAX_STREAM_FRAME_LEN",
        ));
    }
    let len_bytes = (frame.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(frame).await?;
    writer.flush().await
}

/// 从任意异步流读取 4 字节大端长度前缀帧。
pub async fn read_length_prefixed<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_STREAM_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// 发起 TCP + TLS 1.3 客户端连接（ALPN = `nexus-mesh-v2/tls`）。
pub async fn connect_tcp_tls(remote: SocketAddr, sni: &str) -> io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(remote).await?;
    let _ = tcp.set_nodelay(true);
    let cfg = make_client_config(vec![ALPN_TLS.to_vec()]);
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
    let tls = connector.connect(server_name, tcp).await?;
    Ok(TlsStream::Client(tls))
}

/// 服务端接收 TCP + TLS 1.3 连接（可供 443 复用器按 ALPN 分发）。
pub async fn accept_tcp_tls(
    tcp: TcpStream,
    server_cfg: Arc<rustls::ServerConfig>,
) -> io::Result<tokio_rustls::server::TlsStream<TcpStream>> {
    let _ = tcp.set_nodelay(true);
    let acceptor = TlsAcceptor::from(server_cfg);
    acceptor.accept(tcp).await
}
