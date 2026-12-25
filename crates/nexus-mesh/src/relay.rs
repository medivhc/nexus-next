//! 实验性本机中继（`nexus-relay`，R403 / F403-3），仅允许回环监听。
//! 注册没有身份认证；禁止生产部署、端口转发或对外暴露。
//!
//! 关键特性：
//! - 同一端口同时监听 UDP（Raw UDP 盲转）与 TCP/TLS 1.3（按 ALPN 复用 `nexus-mesh-v2/tls` 与 `http/1.1` WSS）；
//! - 本机实验支持跨传输互转；公网、跨设备部署及真实身份认证尚未实现；
//! - 中继节点**不持有任何会话密钥**，仅按 32 字节 `NodeId` 盲转端到端加密的 `Noise_IKpsk2` 帧。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use nexus_mesh_core::types::NodeId;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, RwLock, Semaphore};

use crate::tcp_tls::{accept_tcp_tls, read_length_prefixed, write_length_prefixed};
use crate::tls::{generate_ephemeral_cert, make_server_config, ALPN_HTTP11, ALPN_TLS};
use crate::udp::bind_udp_socket;
use crate::wss::{accept_wss_upgrade, read_ws_binary, write_ws_binary};

pub const RELAY_MAGIC: [u8; 2] = *b"NR";
pub const OP_REGISTER: u8 = 1;
pub const OP_FORWARD: u8 = 2;
pub const OP_REGISTERED_ACK: u8 = 3;
const MAX_PEERS: usize = 256;
const MAX_STREAMS: usize = 64;

/// 编码中继注册包：`b"NR" | OP_REGISTER(1) | node_id(32)`。
pub fn encode_register(node_id: NodeId) -> Vec<u8> {
    let mut out = Vec::with_capacity(35);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_REGISTER);
    out.extend_from_slice(&node_id.0);
    out
}

/// 编码中继盲转包：`b"NR" | OP_FORWARD(2) | dst_node_id(32) | opaque_payload(...)`。
pub fn encode_forward(dst: NodeId, opaque_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(35 + opaque_payload.len());
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_FORWARD);
    out.extend_from_slice(&dst.0);
    out.extend_from_slice(opaque_payload);
    out
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayPacket<'a> {
    Register(NodeId),
    Forward { dst: NodeId, payload: &'a [u8] },
    RegisteredAck,
}

pub fn decode_relay_packet(buf: &[u8]) -> Option<RelayPacket<'_>> {
    if buf.len() < 3 || buf[0..2] != RELAY_MAGIC {
        return None;
    }
    match buf[2] {
        OP_REGISTER if buf.len() == 35 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            Some(RelayPacket::Register(NodeId(id)))
        }
        OP_FORWARD if buf.len() > 35 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            Some(RelayPacket::Forward {
                dst: NodeId(id),
                payload: &buf[35..],
            })
        }
        OP_REGISTERED_ACK if buf.len() == 3 => Some(RelayPacket::RegisteredAck),
        _ => None,
    }
}

#[derive(Clone)]
enum PeerSink {
    Udp(SocketAddr),
    Stream(mpsc::Sender<Vec<u8>>),
}

impl PeerSink {
    fn same_connection(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Udp(a), Self::Udp(b)) => a == b,
            (Self::Stream(a), Self::Stream(b)) => a.same_channel(b),
            _ => false,
        }
    }
}

// This is collision containment, not proof of identity. First registration
// still trusts the supplied ID; keep the experiment on loopback only.
fn register_peer(table: &mut HashMap<NodeId, PeerSink>, id: NodeId, sink: PeerSink) -> bool {
    if let Some(existing) = table.get(&id) {
        return existing.same_connection(&sink);
    }
    if table.len() >= MAX_PEERS || table.values().any(|existing| existing.same_connection(&sink)) {
        return false;
    }
    table.insert(id, sink);
    true
}

/// Local experimental relay; not suitable for production.
pub struct RelayServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl RelayServer {
    /// 仅启动回环地址的实验中继，允许 `:0` 自动选择本机端口。
    /// 禁止代理转发该端口；本地注册仍未认证。
    pub async fn start(bind_addr: SocketAddr) -> io::Result<Self> {
        // Fail closed before opening any socket: TLS here does not authenticate
        // the registered NodeId, so even explicit non-loopback binds are unsafe.
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                "experimental unauthenticated mesh relay is loopback-only"));
        }
        let tcp_listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = tcp_listener.local_addr()?;
        // 绑定与 TCP 相同的精确端口号（单端口 443 复用）。
        let udp_socket = Arc::new(bind_udp_socket(actual_addr, true)?);
        let udp_addr = udp_socket.local_addr()?;

        let (certs, key) =
            generate_ephemeral_cert(&["nexus.relay", "localhost"]).map_err(io::Error::other)?;
        let tls_cfg = make_server_config(certs, key, vec![ALPN_TLS.to_vec(), ALPN_HTTP11.to_vec()])
            .map_err(io::Error::other)?;

        let table: Arc<RwLock<HashMap<NodeId, PeerSink>>> = Arc::new(RwLock::new(HashMap::new()));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // UDP 盲转任务
        {
            let sock = Arc::clone(&udp_socket);
            let tbl = Arc::clone(&table);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, src)) = res else { continue };
                            if !src.ip().is_loopback() { continue; }
                            match decode_relay_packet(&buf[..n]) {
                                Some(RelayPacket::Register(node_id)) => {
                                    let registered = register_peer(&mut *tbl.write().await, node_id, PeerSink::Udp(src));
                                    if registered {
                                        let _ = sock.send_to(&[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK], src).await;
                                    }
                                }
                                Some(RelayPacket::Forward { dst, payload }) => {
                                    let sink = {
                                        let table = tbl.read().await;
                                        if !table.values().any(|sink| sink.same_connection(&PeerSink::Udp(src))) {
                                            continue;
                                        }
                                        table.get(&dst).cloned()
                                    };
                                    if let Some(target) = sink {
                                        dispatch_to_sink(&sock, target, payload).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });
        }

        // TCP/TLS + WSS ALPN 复用接收任务
        {
            let sock = Arc::clone(&udp_socket);
            let tbl = Arc::clone(&table);
            let mut rx = shutdown_rx.clone();
            let permits = Arc::new(Semaphore::new(MAX_STREAMS));
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = tcp_listener.accept() => {
                            let Ok((tcp, peer)) = res else { continue };
                            if !peer.ip().is_loopback() { continue; }
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue };
                            let tls_cfg = Arc::clone(&tls_cfg);
                            let tbl = Arc::clone(&tbl);
                            let sock = Arc::clone(&sock);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let Ok(mut tls) = accept_tcp_tls(tcp, tls_cfg).await else { return };
                                let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
                                let is_wss = alpn.as_deref() == Some(ALPN_HTTP11);
                                if is_wss && accept_wss_upgrade(&mut tls).await.is_err() {
                                    return;
                                }
                                serve_stream_peer(tls, is_wss, tbl, sock).await;
                            });
                        }
                    }
                }
            });
        }

        Ok(Self {
            udp_addr,
            tcp_addr: actual_addr,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn dispatch_to_sink(udp_socket: &UdpSocket, sink: PeerSink, opaque_payload: &[u8]) {
    match sink {
        PeerSink::Udp(addr) => {
            let _ = udp_socket.send_to(opaque_payload, addr).await;
        }
        PeerSink::Stream(tx) => {
            let _ = tx.try_send(opaque_payload.to_vec());
        }
    }
}

async fn serve_stream_peer(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    is_wss: bool,
    table: Arc<RwLock<HashMap<NodeId, PeerSink>>>,
    udp_socket: Arc<UdpSocket>,
) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let mut registered: Option<NodeId> = None;

    loop {
        tokio::select! {
            maybe_out = rx.recv() => {
                let Some(payload) = maybe_out else { break };
                let res = if is_wss {
                    write_ws_binary(&mut stream, &payload, false).await
                } else {
                    write_length_prefixed(&mut stream, &payload).await
                };
                if res.is_err() {
                    break;
                }
            }
            maybe_in = async {
                if is_wss {
                    read_ws_binary(&mut stream).await
                } else {
                    read_length_prefixed(&mut stream).await
                }
            } => {
                let Ok(frame) = maybe_in else { break };
                match decode_relay_packet(&frame) {
                    Some(RelayPacket::Register(node_id)) => {
                        if registered.is_some_and(|id| id != node_id)
                            || !register_peer(&mut *table.write().await, node_id, PeerSink::Stream(tx.clone())) {
                            break;
                        }
                        registered = Some(node_id);
                        let ack = [RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK];
                        let res = if is_wss {
                            write_ws_binary(&mut stream, &ack, false).await
                        } else {
                            write_length_prefixed(&mut stream, &ack).await
                        };
                        if res.is_err() {
                            break;
                        }
                    }
                    Some(RelayPacket::Forward { dst, payload }) => {
                        let sink = {
                            let table = table.read().await;
                            if !registered.is_some_and(|id| table.get(&id)
                                .is_some_and(|sink| sink.same_connection(&PeerSink::Stream(tx.clone())))) {
                                continue;
                            }
                            table.get(&dst).cloned()
                        };
                        if let Some(target) = sink {
                            dispatch_to_sink(&udp_socket, target, payload).await;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(id) = registered {
        let mut table = table.write().await;
        if table.get(&id).is_some_and(|sink| sink.same_connection(&PeerSink::Stream(tx))) {
            table.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // covers: R403

    #[tokio::test]
    async fn experimental_relay_rejects_non_loopback_before_bind() {
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
            let result = RelayServer::start(addr.parse().unwrap()).await;
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        }
    }

    #[test]
    fn registration_is_bounded_and_cannot_replace_other_connection() {
        let mut table = HashMap::new();
        let id = NodeId([1; 32]);
        let addr = "127.0.0.1:1234".parse().unwrap();
        let other = "127.0.0.1:1235".parse().unwrap();
        assert!(register_peer(&mut table, id, PeerSink::Udp(addr)));
        assert!(register_peer(&mut table, id, PeerSink::Udp(addr)));
        assert!(!register_peer(&mut table, id, PeerSink::Udp(other)));
        assert!(!register_peer(&mut table, NodeId([2; 32]), PeerSink::Udp(addr)));
        for i in 1..MAX_PEERS {
            let mut bytes = [0; 32];
            bytes[0] = i as u8;
            let address = SocketAddr::from(([127, 0, 0, 1], 2000 + i as u16));
            assert!(register_peer(&mut table, NodeId(bytes), PeerSink::Udp(address)));
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert!(!register_peer(&mut table, NodeId([0; 32]), PeerSink::Udp(other)));
        assert!(table[&id].same_connection(&PeerSink::Udp(addr)));
    }
}
