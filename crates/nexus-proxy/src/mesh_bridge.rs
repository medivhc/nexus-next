//! 生产风格真实 Mesh 数据面桥接实现（`R406`–`R408` / `R107`）。
//!
//! 将 [`NativeProxyEngine`](crate::listener::NativeProxyEngine) 决策出的
//! `MeshInternal`（`.internal` 网内域名 / Mesh 虚拟网段）与 `MeshExit(exit_id)`（R107 地域/固定出口）
//! 真正桥接到真实的 L3 Mesh 虚拟 IP 与远端出口节点网关，并保持严格 fail-closed 边界：
//! - 未知 `.internal` 域名绝不回退到公网 DNS 或 `Direct`；
//! - 未知 `exit_id` 或配置为 `Direct` 的伪出口绝不降级直连；
//! - 支持运行时热更新网内 MagicDNS 映射表与出口网关表（无需重启代理监听器）。

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::listener::{BoxedDuplexStream, MeshBridge, MeshDialFuture, MeshDialTarget};
use crate::outbound::{dial_outbound, OutboundSpec};

/// 判断 IP 是否属于 Nexus Mesh 虚拟地址空间（RFC 6598 `100.64.0.0/10` 或 ULA `fd00::/8`）。
pub fn is_mesh_virtual_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xff00) == 0xfd00,
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 连接 `NativeProxyEngine` 与 L3 `nexus-mesh` 虚拟网络 / 出口节点网关的真实异步桥接器。
#[derive(Debug, Default)]
pub struct MeshTunnelBridge {
    internal_hosts: Arc<RwLock<BTreeMap<String, IpAddr>>>,
    exit_gateways: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
}

impl MeshTunnelBridge {
    /// 创建空的真实 Mesh 桥接器（默认严格 fail-closed，未注册目标一律拒绝）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册或热更新网内 `.internal` 域名到真实目标 IP（Mesh 虚拟 IP 或本机回环实验室地址）。
    pub async fn register_internal_host(&self, host: impl Into<String>, ip: IpAddr) {
        let key = normalize_host(&host.into());
        if !key.is_empty() {
            self.internal_hosts.write().await.insert(key, ip);
        }
    }

    /// 移除网内域名映射。
    pub async fn remove_internal_host(&self, host: &str) -> Option<IpAddr> {
        self.internal_hosts
            .write()
            .await
            .remove(&normalize_host(host))
    }

    /// 注册或热更新指定 `exit_id` 对应的远端 Mesh 出口节点隧道网关。
    ///
    /// 严格禁止将 `OutboundSpec::Direct` 注册为 Mesh 出口（防止 `MeshExit` 被静默降级为本机直连）。
    pub async fn register_exit_gateway(
        &self,
        exit_id: impl Into<String>,
        gateway: OutboundSpec,
    ) -> io::Result<()> {
        if matches!(gateway, OutboundSpec::Direct) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MeshExit gateway cannot be Direct (fail-closed)",
            ));
        }
        self.exit_gateways
            .write()
            .await
            .insert(exit_id.into(), gateway);
        Ok(())
    }

    /// 移除指定出口节点网关（节点下线或健康失效时调用，后续请求立即 fail-closed）。
    pub async fn remove_exit_gateway(&self, exit_id: &str) -> Option<OutboundSpec> {
        self.exit_gateways.write().await.remove(exit_id)
    }

    /// 解析 `MeshInternal` 目标 IP：优先查 MagicDNS 映射表，其次仅放行 Mesh 虚拟网段字面量 IP。
    pub async fn resolve_internal_ip(&self, host: &str) -> Option<IpAddr> {
        let norm = normalize_host(host);
        if let Some(&ip) = self.internal_hosts.read().await.get(&norm) {
            return Some(ip);
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if is_mesh_virtual_ip(ip) {
                return Some(ip);
            }
        }
        None
    }
}

impl MeshBridge for MeshTunnelBridge {
    fn dial(&self, target: MeshDialTarget) -> MeshDialFuture<'_> {
        Box::pin(async move {
            match target {
                MeshDialTarget::Internal(t) => {
                    let ip = self.resolve_internal_ip(&t.host).await.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("unregistered mesh internal host: {}", t.host),
                        )
                    })?;
                    let stream = TcpStream::connect((ip, t.port)).await?;
                    let _ = stream.set_nodelay(true);
                    Ok(Box::new(stream) as BoxedDuplexStream)
                }
                MeshDialTarget::Exit { exit_id, target } => {
                    let spec = self
                        .exit_gateways
                        .read()
                        .await
                        .get(&exit_id)
                        .cloned()
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("unknown mesh exit gateway: {exit_id}"),
                            )
                        })?;
                    if matches!(spec, OutboundSpec::Direct) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("mesh exit gateway {exit_id} refused Direct downgrade"),
                        ));
                    }
                    let stream = dial_outbound(&spec, &target).await?;
                    Ok(Box::new(stream) as BoxedDuplexStream)
                }
            }
        })
    }
}

/// 便捷工具：将 IPv4/IPv6 虚拟地址格式化为 `IpAddr`。
pub fn mesh_v4(octets: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(octets))
}

pub fn mesh_v6(segments: [u16; 8]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(segments))
}
