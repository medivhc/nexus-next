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
use std::time::Instant;

use nexus_proxy_core::path_planner::{
    select_optimal_path, ActiveChoice, EgressKind, FlowKind, PathCandidate, PathHardConstraints,
    PathHealth, PathStatsTracker, PlanDecision, PlannerConfig,
};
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

/// 绑定在 [`NativeProxyEngine`] 上的运行时最优路径规划状态（R107 / R108）。
struct OptimalPathRuntime {
    candidates: Vec<PathCandidate>,
    tracker: PathStatsTracker,
    active: Option<ActiveChoice>,
    cfg: PlannerConfig,
    epoch: Instant,
}

impl OptimalPathRuntime {
    fn new(candidates: Vec<PathCandidate>, cfg: PlannerConfig) -> Self {
        Self {
            candidates,
            tracker: PathStatsTracker::new(cfg),
            active: None,
            cfg,
            epoch: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }
}

/// 单进程混合代理引擎运行实例。
pub struct NativeProxyEngine {
    listen_addr: SocketAddr,
    policy: Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: Arc<RwLock<Vec<ExitCandidate>>>,
    mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>>,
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
        let path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>> = Arc::new(RwLock::new(None));

        let p = Arc::clone(&policy);
        let o = Arc::clone(&outbounds);
        let e = Arc::clone(&exits);
        let mb = Arc::clone(&mesh_bridge);
        let pr = Arc::clone(&path_runtime);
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
                let pr = Arc::clone(&pr);
                let h = h.clone();
                tokio::spawn(async move {
                    let _ = handle_client(client, p, o, e, mb, pr, h).await;
                });
            }
        });

        Ok(Self {
            listen_addr,
            policy,
            outbounds,
            exits,
            mesh_bridge,
            path_runtime,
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

    /// 启用运行时最优路径规划器（基于被动 EWMA、滞回与熔断在合法候选中自动选路）。
    pub async fn set_path_planner(&self, candidates: Vec<PathCandidate>, cfg: PlannerConfig) {
        *self.path_runtime.write().await = Some(OptimalPathRuntime::new(candidates, cfg));
    }

    /// 读取当前路径规划器的实时被动观测快照。
    pub async fn path_stats_snapshot(&self) -> BTreeMap<String, PathHealth> {
        let guard = self.path_runtime.read().await;
        guard
            .as_ref()
            .map(|r| r.tracker.snapshot().clone())
            .unwrap_or_default()
    }

    /// 记录一次候选路径失败（供外部探测或测试夹具触发熔断切换）。
    pub async fn record_path_failure(&self, candidate_id: &str) {
        let mut guard = self.path_runtime.write().await;
        if let Some(rt) = guard.as_mut() {
            let now_ms = rt.now_ms();
            rt.tracker.record_failure(candidate_id, now_ms);
        }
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
    path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>>,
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
            let maybe_plan = select_runtime_plan(&path_runtime, None).await;
            if let Some(plan) = maybe_plan {
                return dial_planned_path(
                    client,
                    target,
                    plan,
                    outbounds,
                    mesh_bridge,
                    path_runtime,
                )
                .await;
            }
            let mut upstream = dial_outbound(&OutboundSpec::Direct, &target).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::ProxyOutbound(chain) => {
            let Some(first) = chain.first() else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "empty proxy outbound chain",
                ));
            };
            if first.eq_ignore_ascii_case("REJECT") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by rule",
                ));
            }
            if first.eq_ignore_ascii_case("DIRECT") {
                let maybe_plan = select_runtime_plan(&path_runtime, None).await;
                if let Some(plan) = maybe_plan {
                    return dial_planned_path(
                        client,
                        target,
                        plan,
                        outbounds,
                        mesh_bridge,
                        path_runtime,
                    )
                    .await;
                }
                let mut upstream = dial_outbound(&OutboundSpec::Direct, &target).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                Ok(())
            } else {
                // 先按策略代理链限定允许的已配置代理出站集合，严禁绕过指定代理改走 SelfDirect / MeshExit。
                let configured_chain: Vec<String> = {
                    let ob_guard = outbounds.read().await;
                    chain
                        .iter()
                        .filter(|name| ob_guard.contains_key(name.as_str()))
                        .cloned()
                        .collect()
                };
                if configured_chain.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("unknown outbound: {first}"),
                    ));
                }
                // 仅在代理链内已注册的候选中执行路径规划（若无匹配候选则直接按策略链首个出站拨号）。
                let maybe_plan =
                    select_runtime_plan(&path_runtime, Some(&configured_chain)).await;
                if let Some(plan) = maybe_plan {
                    return dial_planned_path(
                        client,
                        target,
                        plan,
                        outbounds,
                        mesh_bridge,
                        path_runtime,
                    )
                    .await;
                }
                let spec = outbounds
                    .read()
                    .await
                    .get(&configured_chain[0])
                    .cloned()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("unknown outbound: {}", configured_chain[0]),
                        )
                    })?;
                let mut upstream = dial_outbound(&spec, &target).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                Ok(())
            }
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

async fn select_runtime_plan(
    path_runtime: &Arc<RwLock<Option<OptimalPathRuntime>>>,
    allowed_proxy_chain: Option<&[String]>,
) -> Option<PlanDecision> {
    let mut guard = path_runtime.write().await;
    let rt = guard.as_mut()?;
    let now_ms = rt.now_ms();
    let plan = match allowed_proxy_chain {
        None => select_optimal_path(
            &PathHardConstraints::default(),
            &rt.candidates,
            rt.tracker.snapshot(),
            FlowKind::Interactive,
            rt.active.as_ref(),
            now_ms,
            &rt.cfg,
        ),
        Some(chain) => {
            let scoped: Vec<PathCandidate> = rt
                .candidates
                .iter()
                .filter(|c| match &c.kind {
                    EgressKind::ProxyOutbound { name } => chain.iter().any(|a| a == name),
                    _ => false,
                })
                .cloned()
                .collect();
            if scoped.is_empty() {
                return None;
            }
            select_optimal_path(
                &PathHardConstraints::default(),
                &scoped,
                rt.tracker.snapshot(),
                FlowKind::Interactive,
                rt.active.as_ref(),
                now_ms,
                &rt.cfg,
            )
        }
    };
    if let PlanDecision::Selected {
        ref candidate_id, ..
    } = plan
    {
        if rt
            .active
            .as_ref()
            .is_none_or(|a| a.candidate_id != *candidate_id)
        {
            rt.active = Some(ActiveChoice {
                candidate_id: candidate_id.clone(),
                selected_at_ms: now_ms,
            });
        }
    }
    Some(plan)
}

async fn dial_planned_path(
    mut client: TcpStream,
    target: TargetAddr,
    plan: PlanDecision,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>>,
) -> io::Result<()> {
    let (candidate_id, kind) = match plan {
        PlanDecision::Selected {
            candidate_id, kind, ..
        } => (candidate_id, kind),
        PlanDecision::FailClosed { reason } => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("path planner fail-closed: {reason:?}"),
            ));
        }
    };

    let t0 = Instant::now();
    let dial_res: io::Result<BoxedDuplexStream> = match kind {
        EgressKind::SelfDirect => dial_outbound(&OutboundSpec::Direct, &target)
            .await
            .map(|s| Box::new(s) as BoxedDuplexStream),
        EgressKind::ProxyOutbound { name } => {
            let spec = outbounds.read().await.get(&name).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("unknown outbound: {name}"))
            })?;
            dial_outbound(&spec, &target)
                .await
                .map(|s| Box::new(s) as BoxedDuplexStream)
        }
        EgressKind::MeshExit { node_id } => {
            let bridge = mesh_bridge.read().await.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mesh exit requires mesh bridge",
                )
            })?;
            bridge
                .dial(MeshDialTarget::Exit {
                    exit_id: node_id,
                    target,
                })
                .await
        }
        EgressKind::MultiHopExit {
            via_node,
            exit_node,
        } => {
            let bridge = mesh_bridge.read().await.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "multi-hop exit requires mesh bridge",
                )
            })?;
            bridge
                .dial(MeshDialTarget::Exit {
                    exit_id: format!("{via_node}->{exit_node}"),
                    target,
                })
                .await
        }
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match dial_res {
        Ok(mut upstream) => {
            {
                let mut guard = path_runtime.write().await;
                if let Some(rt) = guard.as_mut() {
                    let now_ms = rt.now_ms();
                    rt.tracker.record_success(
                        &candidate_id,
                        elapsed_ms.max(0.1),
                        0.0,
                        None,
                        now_ms,
                    );
                }
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        Err(err) => {
            {
                let mut guard = path_runtime.write().await;
                if let Some(rt) = guard.as_mut() {
                    let now_ms = rt.now_ms();
                    rt.tracker.record_failure(&candidate_id, now_ms);
                }
            }
            Err(err)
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
