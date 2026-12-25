//! Raw UDP 高速主路径传输（支持 `SO_REUSEPORT` 多核绑定与大缓冲，R401）。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

const DEFAULT_BUF_BYTES: usize = 4 * 1024 * 1024;

/// 绑定优化后的非阻塞 UDP 套接字（可选 `SO_REUSEPORT` 供多核 per-core worker 复用）。
pub fn bind_udp_socket(addr: SocketAddr, reuse_port: bool) -> io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    let _ = sock.set_recv_buffer_size(DEFAULT_BUF_BYTES);
    let _ = sock.set_send_buffer_size(DEFAULT_BUF_BYTES);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// 面向单条对端地址的 Raw UDP 链路句柄（`Send + Sync`）。
#[derive(Clone)]
pub struct UdpLink {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
}

impl UdpLink {
    pub fn new(socket: Arc<UdpSocket>, peer: SocketAddr) -> Self {
        Self { socket, peer }
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        self.socket.send_to(frame, self.peer).await
    }

    pub fn socket(&self) -> &Arc<UdpSocket> {
        &self.socket
    }
}
