//! 单端口混合入站代理监听器（SOCKS5 + HTTP CONNECT + 自动 TLS/HTTP SNI 嗅探，R406–R408）。
//!
//! 每条入站 TCP 连接仅经过 **一次** `UnifiedPolicyEngine` 统一决策：
//! - `.internal` / 全局 `Reject` / R107 硬约束 / 未知 UID 严格 fail-closed；
//! - 绝不等待过期健康探针（仅读取 `HealthCache` 快照）；
//! - 彻底零外部 `clash-rs` 子进程。

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use nexus_proxy_core::pipeline::{
    ExitCandidate, UidTrustState, UnifiedDecision, UnifiedPolicyEngine,
};
use nexus_proxy_core::rules::{MatchContext, NetworkProto};
use nexus_proxy_core::sniff::sniff_tcp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

use crate::health::HealthCache;
use crate::outbound::{dial_outbound, OutboundSpec, TargetAddr};

/// 经由 Mesh 数据面建立的双向异步流。
pub trait AsyncDuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncDuplexStream for T {}

/// 装箱后的 Mesh 双向异步流。
pub type BoxedDuplexStream = Box<dyn AsyncDuplexStream>;

/// [`MeshBridge::dial`] 返回的异步拨号 Future。
pub type MeshDialFuture<'a> =
    Pin<Box<dyn Future<Output = io::Result<BoxedDuplexStream>> + Send + 'a>>;

/// Mesh 数据面拨号目标（`MeshInternal` 或 `MeshExit`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshDialTarget {
    /// 网内 `.internal` / 虚拟网段直连目标。
    Internal(TargetAddr),
    /// 指定出口节点 ID 的出网隧道目标。
    Exit { exit_id: String, target: TargetAddr },
}

/// 可注入的 Mesh 数据面桥接接口（避免 `nexus-proxy` 强耦合 `nexus-mesh` 运行时）。
pub trait MeshBridge: Send + Sync {
    fn dial(&self, target: MeshDialTarget) -> MeshDialFuture<'_>;
}

/// 单进程混合代理引擎运行实例。
pub struct NativeProxyEngine {
    listen_addr: SocketAddr,
    policy: Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: Arc<RwLock<Vec<ExitCandidate>>>,
    mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    health: HealthCache,
}

impl NativeProxyEngine {
    pub async fn bind(
        bind_addr: SocketAddr,
        policy: UnifiedPolicyEngine,
        outbounds: BTreeMap<String, OutboundSpec>,
        exits: Vec<ExitCandidate>,
        health: HealthCache,
    ) -> io::Result<Self> {
        // This experimental listener has no client authentication. Never expose it
        // on a LAN/public interface, including wildcard addresses.
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental native proxy is loopback-only",
            ));
        }
        let listener = TcpListener::bind(bind_addr).await?;
        let listen_addr = listener.local_addr()?;
        let policy = Arc::new(RwLock::new(policy));
        let outbounds = Arc::new(RwLock::new(outbounds));
        let exits = Arc::new(RwLock::new(exits));
        let mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>> = Arc::new(RwLock::new(None));

        let p = Arc::clone(&policy);
        let o = Arc::clone(&outbounds);
        let e = Arc::clone(&exits);
        let mb = Arc::clone(&mesh_bridge);
        let h = health.clone();
        tokio::spawn(async move {
            loop {
                let Ok((client, peer)) = listener.accept().await else {
                    break;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let _ = client.set_nodelay(true);
                let p = Arc::clone(&p);
                let o = Arc::clone(&o);
                let e = Arc::clone(&e);
                let mb = Arc::clone(&mb);
                let h = h.clone();
                tokio::spawn(async move {
                    let _ = handle_client(client, p, o, e, mb, h).await;
                });
            }
        });

        Ok(Self {
            listen_addr,
            policy,
            outbounds,
            exits,
            mesh_bridge,
            health,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub async fn update_policy(&self, policy: UnifiedPolicyEngine) {
        *self.policy.write().await = policy;
    }

    pub async fn update_outbounds(&self, outbounds: BTreeMap<String, OutboundSpec>) {
        *self.outbounds.write().await = outbounds;
    }

    pub async fn update_exits(&self, exits: Vec<ExitCandidate>) {
        *self.exits.write().await = exits;
    }

    /// 注入或清除 Mesh 数据面桥接器（用于 `MeshInternal` 与 `MeshExit` 决策转发）。
    pub async fn set_mesh_bridge(&self, bridge: Option<Arc<dyn MeshBridge>>) {
        *self.mesh_bridge.write().await = bridge;
    }

    pub fn health(&self) -> &HealthCache {
        &self.health
    }
}

async fn handle_client(
    mut client: TcpStream,
    policy: Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: Arc<RwLock<Vec<ExitCandidate>>>,
    mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    health: HealthCache,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;

    let (target, is_socks5) = if first[0] == 0x05 {
        (accept_socks5_connect(&mut client).await?, true)
    } else {
        (accept_http_connect(&mut client, first[0]).await?, false)
    };

    // 若目标仅是 IP 字面量，尝试非阻塞嗅探首包 TLS SNI / HTTP Host（仅 peek，不消耗字节流）。
    let mut sniffed_domain: Option<String> = None;
    let dst_ip = target.host.parse::<IpAddr>().ok();
    if is_socks5 && dst_ip.is_some() {
        let mut peek_buf = [0u8; 1024];
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(80),
            client.peek(&mut peek_buf),
        )
        .await
        {
            sniffed_domain = sniff_tcp(&peek_buf[..n]).map(|s| s.host().to_string());
        }
    }

    let domain = sniffed_domain.as_deref().or(if dst_ip.is_none() {
        Some(target.host.as_str())
    } else {
        None
    });

    let ctx = MatchContext {
        domain,
        dst_ip4: match dst_ip {
            Some(IpAddr::V4(ip)) => Some(ip.octets()),
            _ => None,
        },
        dst_ip6: match dst_ip {
            Some(IpAddr::V6(ip)) => Some(ip.octets()),
            _ => None,
        },
        dst_port: target.port,
        src_ip4: None,
        network: Some(NetworkProto::Tcp),
        process_name: None,
        app_package: None,
        geo_site_tags: &[],
        geo_ip_code: None,
    };

    let h_snap = health.snapshot().await;
    let e_snap = exits.read().await.clone();
    let decision =
        policy
            .read()
            .await
            .decide(&ctx, UidTrustState::NotRequired, &e_snap, &h_snap, 0);

    match decision {
        UnifiedDecision::Direct => {
            let mut upstream = dial_outbound(&OutboundSpec::Direct, &target).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::ProxyOutbound(chain) => {
            let Some(name) = chain.first() else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "empty proxy outbound chain",
                ));
            };
            let outbound_spec = if name.eq_ignore_ascii_case("DIRECT") {
                OutboundSpec::Direct
            } else if name.eq_ignore_ascii_case("REJECT") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by rule",
                ));
            } else {
                outbounds.read().await.get(name).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("unknown outbound: {name}"))
                })?
            };
            let mut upstream = dial_outbound(&outbound_spec, &target).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::MeshInternal => {
            let bridge = mesh_bridge.read().await.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mesh internal/exit route must use mesh data plane",
                )
            })?;
            // 桥接失败严格 fail-closed，绝不降级 Direct。
            let mut upstream = bridge.dial(MeshDialTarget::Internal(target)).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::MeshExit(exit_id) => {
            let bridge = mesh_bridge.read().await.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mesh internal/exit route must use mesh data plane",
                )
            })?;
            // 桥接失败严格 fail-closed，绝不降级 Direct。
            let mut upstream = bridge
                .dial(MeshDialTarget::Exit { exit_id, target })
                .await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::RejectByRule | UnifiedDecision::RejectFailClosed(_) => {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked by unified policy: {decision:?}"),
            ))
        }
    }
}

async fn accept_socks5_connect(client: &mut TcpStream) -> io::Result<TargetAddr> {
    let mut nmethods = [0u8; 1];
    client.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    if !methods.is_empty() {
        client.read_exact(&mut methods).await?;
    }
    // 选择无鉴权（本地监听回环）
    client.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only socks5 CONNECT supported",
        ));
    }
    let host = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            client.read_exact(&mut b).await?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid socks5 atyp",
            ));
        }
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    // 回复成功，使客户端发送首包（供非阻塞 SNI 嗅探）
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(TargetAddr::new(host, port))
}

async fn accept_http_connect(client: &mut TcpStream, first_byte: u8) -> io::Result<TargetAddr> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut b = [0u8; 1];
    while buf.len() < 8192 {
        client.read_exact(&mut b).await?;
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only HTTP CONNECT supported on mixed inbound",
        ));
    }
    let (host, port_s) = target
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid CONNECT target"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_s
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid CONNECT port"))?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(TargetAddr::new(host, port))
}
