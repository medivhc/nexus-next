//! 单二进制 443 端口复用无状态盲转中继（`nexus-relay`，R403 / F403-3）。
//!
//! 关键特性：
//! - 同一端口同时监听 UDP（Raw UDP 盲转）与 TCP/TLS 1.3（按 ALPN 复用 `nexus-mesh-v2/tls` 与 `http/1.1` WSS）；
//! - 支持跨传输协议互转（例如手机经 WSS-443 接入，家庭节点经 Raw UDP 接入，经同一中继端到端互通）；
//! - 中继节点**不持有任何会话密钥**，仅按 32 字节 `NodeId` 盲转端到端加密的 `Noise_IKpsk2` 帧；
//! - 注册报文必须携带 Ed25519 签名与时间戳窗口（`OP_REGISTER_SIGNED`），拒绝未签名抢注；
//! - 叠加 #303 实验中继回环隔离与连接/并发上限（`MAX_PEERS` / `MAX_STREAMS`），待公网部署验收后放开。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nexus_mesh_core::types::NodeId;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, RwLock, Semaphore};

use crate::tcp_tls::{accept_tcp_tls, read_length_prefixed, write_length_prefixed};
use crate::tls::{generate_ephemeral_cert, make_server_config, ALPN_HTTP11, ALPN_TLS};
use crate::udp::bind_udp_socket;
use crate::wss::{accept_wss_upgrade, read_ws_binary_checked, write_ws_binary};

pub const RELAY_MAGIC: [u8; 2] = *b"NR";
pub const OP_REGISTER: u8 = 1;
pub const OP_FORWARD: u8 = 2;
pub const OP_REGISTERED_ACK: u8 = 3;
pub const OP_REGISTER_SIGNED: u8 = 4;

const MAX_PEERS: usize = 64;
const MAX_STREAMS: usize = 64;
const REGISTER_SIGN_DOMAIN: &[u8] = b"nexus/relay-register/v1\0";
/// 签名注册允许的墙上时钟偏差窗口（秒）。
const REGISTER_MAX_SKEW_SECS: u64 = 120;

fn wall_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn register_signable_bytes(node_id: NodeId, ts_secs: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(REGISTER_SIGN_DOMAIN.len() + 40);
    msg.extend_from_slice(REGISTER_SIGN_DOMAIN);
    msg.extend_from_slice(&node_id.0);
    msg.extend_from_slice(&ts_secs.to_be_bytes());
    msg
}

/// 编码无签名注册包（仅保留解码兼容；服务端默认拒绝无签名注册）。
pub fn encode_register(node_id: NodeId) -> Vec<u8> {
    let mut out = Vec::with_capacity(35);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_REGISTER);
    out.extend_from_slice(&node_id.0);
    out
}

/// 编码带 Ed25519 签名与时间戳的中继注册包（防公开 `NodeId` 抢注与旧包重放）：
/// `b"NR" | OP_REGISTER_SIGNED(4) | node_id(32) | ts_secs(8) | sig(64)`（107 字节）。
pub fn encode_signed_register(node_seed: &[u8; 32], ts_secs: u64) -> Vec<u8> {
    let sk = SigningKey::from_bytes(node_seed);
    let node_id = NodeId(sk.verifying_key().to_bytes());
    let msg = register_signable_bytes(node_id, ts_secs);
    let sig = sk.sign(&msg).to_bytes();
    let mut out = Vec::with_capacity(107);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_REGISTER_SIGNED);
    out.extend_from_slice(&node_id.0);
    out.extend_from_slice(&ts_secs.to_be_bytes());
    out.extend_from_slice(&sig);
    out
}

/// 使用当前系统时间编码签名注册包。
pub fn encode_signed_register_now(node_seed: &[u8; 32]) -> Vec<u8> {
    encode_signed_register(node_seed, wall_time_secs())
}

/// 校验签名注册包的 Ed25519 签名与时间戳窗口。
pub fn verify_signed_register(
    node_id: NodeId,
    ts_secs: u64,
    sig: &[u8; 64],
    now_secs: u64,
) -> bool {
    if now_secs.abs_diff(ts_secs) > REGISTER_MAX_SKEW_SECS {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(&node_id.0) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    let msg = register_signable_bytes(node_id, ts_secs);
    vk.verify(&msg, &signature).is_ok()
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
    RegisterSigned {
        node_id: NodeId,
        ts_secs: u64,
        signature: [u8; 64],
    },
    Forward {
        dst: NodeId,
        payload: &'a [u8],
    },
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
        OP_REGISTER_SIGNED if buf.len() == 107 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&buf[35..43]);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&buf[43..107]);
            Some(RelayPacket::RegisterSigned {
                node_id: NodeId(id),
                ts_secs: u64::from_be_bytes(ts_bytes),
                signature: sig,
            })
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
struct RegisteredEntry {
    owner_id: u64,
    sink: PeerSink,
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

type RelayTable = Arc<RwLock<HashMap<NodeId, RegisteredEntry>>>;

fn register_signed_peer(
    table: &mut HashMap<NodeId, RegisteredEntry>,
    id: NodeId,
    owner_id: u64,
    sink: PeerSink,
) -> bool {
    if !table.contains_key(&id) && table.len() >= MAX_PEERS {
        return false;
    }
    // 经 Ed25519 签名认证后的合法节点可平滑覆盖自身旧连接注册。
    table.insert(id, RegisteredEntry { owner_id, sink });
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
    /// 注册需要 Ed25519 签名，且表项/并发连接均有上限。
    pub async fn start(bind_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_sni(bind_addr, &["nexus.relay", "localhost"]).await
    }

    /// 启动 443 复用中继并指定自签名 TLS 证书 SAN/SNI 列表（用于公网抗封锁前 SNI 伪装配置）。
    pub async fn start_with_sni(bind_addr: SocketAddr, sni_names: &[&str]) -> io::Result<Self> {
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental unauthenticated mesh relay is loopback-only",
            ));
        }
        if sni_names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay SNI list must not be empty",
            ));
        }
        for name in sni_names {
            crate::wss::validate_wss_sni(name)?;
        }
        let tcp_listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = tcp_listener.local_addr()?;
        // 绑定与 TCP 相同的精确端口号（单端口 443 复用）。
        let udp_socket = Arc::new(bind_udp_socket(actual_addr, true)?);
        let udp_addr = udp_socket.local_addr()?;

        let (certs, key) = generate_ephemeral_cert(sni_names).map_err(io::Error::other)?;
        let tls_cfg = make_server_config(certs, key, vec![ALPN_TLS.to_vec(), ALPN_HTTP11.to_vec()])
            .map_err(io::Error::other)?;

        let table: RelayTable = Arc::new(RwLock::new(HashMap::new()));
        let next_owner = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // UDP 盲转任务
        {
            let sock = Arc::clone(&udp_socket);
            let tbl = Arc::clone(&table);
            let owner_seq = Arc::clone(&next_owner);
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
                                Some(RelayPacket::RegisterSigned { node_id, ts_secs, signature }) => {
                                    if verify_signed_register(node_id, ts_secs, &signature, wall_time_secs()) {
                                        let owner_id = owner_seq.fetch_add(1, Ordering::Relaxed);
                                        if register_signed_peer(&mut *tbl.write().await, node_id, owner_id, PeerSink::Udp(src)) {
                                            let _ = sock.send_to(&[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK], src).await;
                                        }
                                    }
                                }
                                Some(RelayPacket::Forward { dst, payload }) => {
                                    let sink = {
                                        let guard = tbl.read().await;
                                        if !guard.values().any(|e| e.sink.same_connection(&PeerSink::Udp(src))) {
                                            continue;
                                        }
                                        guard.get(&dst).map(|e| e.sink.clone())
                                    };
                                    if let Some(target) = sink {
                                        dispatch_to_sink(&sock, target, payload).await;
                                    }
                                }
                                // 拒绝未签名 Register，防止任意客户端抢注公开 NodeId。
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
            let owner_seq = Arc::clone(&next_owner);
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
                            let owner_id = owner_seq.fetch_add(1, Ordering::Relaxed);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let Ok(mut tls) = accept_tcp_tls(tcp, tls_cfg).await else { return };
                                let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
                                let is_wss = alpn.as_deref() == Some(ALPN_HTTP11);
                                if is_wss && accept_wss_upgrade(&mut tls).await.is_err() {
                                    return;
                                }
                                serve_stream_peer(tls, is_wss, tbl, sock, owner_id).await;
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
    table: RelayTable,
    udp_socket: Arc<UdpSocket>,
    owner_id: u64,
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
                    read_ws_binary_checked(&mut stream, Some(true)).await
                } else {
                    read_length_prefixed(&mut stream).await
                }
            } => {
                let Ok(frame) = maybe_in else { break };
                match decode_relay_packet(&frame) {
                    Some(RelayPacket::RegisterSigned { node_id, ts_secs, signature }) => {
                        if verify_signed_register(node_id, ts_secs, &signature, wall_time_secs()) {
                            if !register_signed_peer(
                                &mut *table.write().await,
                                node_id,
                                owner_id,
                                PeerSink::Stream(tx.clone()),
                            ) {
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
                    }
                    Some(RelayPacket::Forward { dst, payload }) => {
                        let sink = {
                            let guard = table.read().await;
                            if !registered.is_some_and(|id| {
                                guard
                                    .get(&id)
                                    .is_some_and(|e| e.owner_id == owner_id && e.sink.same_connection(&PeerSink::Stream(tx.clone())))
                            }) {
                                continue;
                            }
                            guard.get(&dst).map(|e| e.sink.clone())
                        };
                        if let Some(target) = sink {
                            dispatch_to_sink(&udp_socket, target, payload).await;
                        }
                    }
                    // 拒绝未签名 Register，防止抢注公开 NodeId。
                    _ => {}
                }
            }
        }
    }

    // 仅删除仍属于本连接的表项，防止旧连接断开误删新连接注册。
    if let Some(id) = registered {
        let mut tbl = table.write().await;
        if tbl.get(&id).is_some_and(|e| e.owner_id == owner_id) {
            tbl.remove(&id);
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
    fn signed_registration_is_bounded_and_owner_checked() {
        let mut table = HashMap::new();
        let id = NodeId([1; 32]);
        let addr = "127.0.0.1:1234".parse().unwrap();
        let other = "127.0.0.1:1235".parse().unwrap();
        assert!(register_signed_peer(&mut table, id, 1, PeerSink::Udp(addr)));
        assert!(register_signed_peer(
            &mut table,
            id,
            2,
            PeerSink::Udp(other)
        ));
        assert_eq!(table[&id].owner_id, 2);
        for i in 1..MAX_PEERS {
            let mut bytes = [0; 32];
            bytes[0] = i as u8;
            let address = SocketAddr::from(([127, 0, 0, 1], 2000 + i as u16));
            assert!(register_signed_peer(
                &mut table,
                NodeId(bytes),
                (i + 10) as u64,
                PeerSink::Udp(address)
            ));
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert!(!register_signed_peer(
            &mut table,
            NodeId([0; 32]),
            999,
            PeerSink::Udp(other)
        ));
    }
}
