//! 单端口混合入站代理监听器（SOCKS5 + HTTP CONNECT + 自动 TLS/HTTP SNI 嗅探，R406–R408）。
//!
//! 每条入站 TCP 连接仅经过 **一次** `UnifiedPolicyEngine` 统一决策：
//! - `.internal` / 全局 `Reject` / R107 硬约束 / 未知 UID 严格 fail-closed；
//! - 绝不等待过期健康探针（仅读取 `HealthCache` 快照）；
//! - 彻底零外部 `clash-rs` 子进程。

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use nexus_proxy_core::dns::DualStackFakeIpPool;
use nexus_proxy_core::path_planner::{
    select_optimal_path, ActiveChoice, EgressKind, FlowKind, PathCandidate, PathHardConstraints,
    PathHealth, PathStatsTracker, PlanDecision, PlannerConfig,
};
use nexus_proxy_core::pipeline::{
    ExitCandidate, R107HardPolicy, UidTrustState, UnifiedDecision, UnifiedPolicyEngine,
};
use nexus_proxy_core::policy_sync::{
    EffectivePolicy, PolicyDelta, PolicySyncState, SignedPolicyEnvelope, SyncError,
};
use nexus_proxy_core::rules::{
    parse_clash_rule_line, CompiledRuleEngine, MatchContext, NetworkProto, ProxyRule, RuleMatcher,
};
use nexus_proxy_core::sniff::{sniff_tcp, sniff_udp};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, RwLock};

use crate::health::HealthCache;
use crate::outbound::{
    decode_socks5_addr_bytes, dial_outbound, dial_outbound_chain, dial_outbound_udp,
    BoxedProxyUdpSocket, OutboundSpec, TargetAddr,
};

type SharedFakeIpPool = Arc<StdRwLock<Option<Arc<RwLock<DualStackFakeIpPool>>>>>;

const MAX_UDP_SESSIONS_PER_ASSOC: usize = 32;
const MAX_FAKE_IP_UDP_REVERSE_ENTRIES: usize = 256;
const UDP_REPLY_CHAN_CAP: usize = 256;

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
    policy_sync: Arc<RwLock<Option<PolicySyncState>>>,
    fake_ip_pool: SharedFakeIpPool,
    rr_counter: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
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
        let policy_sync: Arc<RwLock<Option<PolicySyncState>>> = Arc::new(RwLock::new(None));
        let fake_ip_pool: SharedFakeIpPool = Arc::new(StdRwLock::new(None));
        let rr_counter = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let p = Arc::clone(&policy);
        let o = Arc::clone(&outbounds);
        let e = Arc::clone(&exits);
        let mb = Arc::clone(&mesh_bridge);
        let pr = Arc::clone(&path_runtime);
        let fp = Arc::clone(&fake_ip_pool);
        let rr = Arc::clone(&rr_counter);
        let h = health.clone();
        tokio::spawn(async move {
            loop {
                let (client, peer) = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => {
                        let Ok(pair) = accepted else { break; };
                        pair
                    }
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
                let fp = Arc::clone(&fp);
                let rr = Arc::clone(&rr);
                let h = h.clone();
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = handle_client(
                        client,
                        listen_addr,
                        p,
                        o,
                        e,
                        mb,
                        pr,
                        fp,
                        rr,
                        h,
                        conn_shutdown,
                    )
                    .await;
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
            policy_sync,
            fake_ip_pool,
            rr_counter,
            shutdown_tx,
            health,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// 挂载或清除双栈 FakeIP 反查池（用于 TCP / TUN / SOCKS5 UDP 自动还原真实域名）。
    pub fn set_fake_ip_pool(&self, pool: Option<Arc<RwLock<DualStackFakeIpPool>>>) {
        if let Ok(mut guard) = self.fake_ip_pool.write() {
            *guard = pool;
        }
    }

    /// 优雅停止监听器接收循环并终止活跃的 SOCKS5 UDP ASSOCIATE 中继。
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// 直接处理来自 TUN 用户态 TCP 栈的连接（复用与 SOCKS5/HTTP CONNECT 相同的单次安全决策与 FakeIP 反查）。
    pub async fn handle_tun_tcp<S>(&self, mut stream: S, dst: SocketAddr) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut target = TargetAddr::new(dst.ip().to_string(), dst.port());
        let fake_domain = resolve_fake_ip_domain(&self.fake_ip_pool, dst.ip()).await;
        if let Some(ref real_domain) = fake_domain {
            target = TargetAddr::new(real_domain.clone(), dst.port());
            return decide_and_relay_stream(
                stream,
                false,
                target,
                Some(real_domain.as_str()),
                None,
                &self.policy,
                &self.outbounds,
                &self.exits,
                &self.mesh_bridge,
                &self.path_runtime,
                &self.rr_counter,
                &self.health,
            )
            .await;
        }

        // 未命中 FakeIP 时尝试短时非阻塞读取首包进行 TLS SNI / HTTP Host 嗅探，并用 PrefixedStream 完整保留首包字节。
        let mut peek_buf = vec![0u8; 1024];
        let mut prefix = Vec::new();
        let mut sniffed_domain: Option<String> = None;
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(80), stream.read(&mut peek_buf)).await
        {
            if n > 0 {
                peek_buf.truncate(n);
                sniffed_domain = sniff_tcp(&peek_buf).map(|s| s.host().to_string());
                prefix = peek_buf;
            }
        }
        let prefixed = PrefixedStream {
            prefix,
            pos: 0,
            inner: stream,
        };
        decide_and_relay_stream(
            prefixed,
            false,
            target,
            sniffed_domain.as_deref(),
            Some(dst.ip()),
            &self.policy,
            &self.outbounds,
            &self.exits,
            &self.mesh_bridge,
            &self.path_runtime,
            &self.rr_counter,
            &self.health,
        )
        .await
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

    /// 绑定跨设备签名增量策略同步状态机（Track B：`R408`/`R409`）。
    pub async fn attach_policy_sync(&self, state: PolicySyncState) {
        *self.policy_sync.write().await = Some(state);
    }

    /// 返回当前已验签生效的策略版本号（未绑定同步器时为 0）。
    pub async fn synced_policy_revision(&self) -> u64 {
        self.policy_sync
            .read()
            .await
            .as_ref()
            .map_or(0, PolicySyncState::last_revision)
    }

    /// 验签并原子热更新全局同步策略与本地覆写层；验签或版本回滚失败时保持旧策略不变（fail-closed）。
    pub async fn apply_signed_policy(
        &self,
        envelope: &SignedPolicyEnvelope,
    ) -> Result<(EffectivePolicy, Option<PolicyDelta>), SyncError> {
        let mut sync_guard = self.policy_sync.write().await;
        let state = sync_guard.as_mut().ok_or(SyncError::UnauthorizedSigner)?;
        let mut candidate = state.clone();
        let (eff, delta) = candidate.apply_envelope(envelope)?;
        let compiled_rules = compile_signed_rules(&eff)?;
        // Await the last lock before publishing either half. Cancelling here
        // leaves the old revision and enforced policy unchanged.
        let mut pol = self.policy.write().await;
        apply_effective_policy_to_engine(&mut pol, &eff, compiled_rules);
        *state = candidate;
        Ok((eff, delta))
    }

    /// Enable experimental telemetry/cooldown only for the exact policy-selected outbound.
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

fn apply_effective_policy_to_engine(
    engine: &mut UnifiedPolicyEngine,
    eff: &EffectivePolicy,
    compiled_rules: CompiledRuleEngine,
) {
    engine.global_reject_suffixes = eff.reject_suffixes.iter().cloned().collect();
    let mut r107_rules = Vec::new();
    let mut r107_policies = BTreeMap::new();
    for (suffix, fixed) in &eff.r107_fixed_exit_rules {
        let pol_name = format!("sync-fixed:{suffix}");
        let region = eff.r107_region_rules.get(suffix).cloned();
        r107_policies.insert(
            pol_name.clone(),
            R107HardPolicy {
                name: pol_name.clone(),
                fixed_exit: Some(fixed.clone()),
                region,
                require_stable_egress: true,
            },
        );
        r107_rules.push((suffix.clone(), pol_name));
    }
    for (suffix, region) in &eff.r107_region_rules {
        if eff.r107_fixed_exit_rules.contains_key(suffix) {
            continue;
        }
        let pol_name = format!("sync-region:{suffix}");
        r107_policies.insert(
            pol_name.clone(),
            R107HardPolicy {
                name: pol_name.clone(),
                fixed_exit: None,
                region: Some(region.clone()),
                require_stable_egress: true,
            },
        );
        r107_rules.push((suffix.clone(), pol_name));
    }
    engine.global_r107_domain_rules = r107_rules;
    engine.r107_policies = r107_policies;
    engine.clash_engine = compiled_rules;
    engine.default_action = eff.default_action.clone();
}

fn signed_atomic_rule(
    kind: &str,
    pattern: &str,
    action: &str,
    no_resolve: bool,
) -> Result<ProxyRule, SyncError> {
    let kind = kind.trim().to_ascii_uppercase();
    // Only matchers backed by NativeProxyEngine's actual TCP MatchContext
    // can appear in a signed update. The generic rule engine supports more
    // types, but absent source/app/geo fields and an unpopulated rule-set map
    // would silently miss or invert a security rule (especially under NOT).
    // DOMAIN-REGEX is deliberately omitted: this runtime's matcher is only
    // a lightweight glob and cannot faithfully interpret signed regexes.
    if !matches!(
        kind.as_str(),
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "DST-PORT"
            | "NETWORK"
    ) || (kind == "NETWORK" && !pattern.trim().eq_ignore_ascii_case("tcp"))
        || pattern.trim().is_empty()
        || pattern.contains(',')
        || pattern.chars().any(char::is_control)
    {
        return Err(SyncError::InvalidPolicy);
    }
    // DomainTrie normalizes the final dot, but logical matchers compare
    // the stored suffix/exact domain directly. Normalize signed input once
    // for both code paths, and never compile an empty/root label.
    let pattern = if matches!(kind.as_str(), "DOMAIN" | "DOMAIN-SUFFIX") {
        let trimmed = pattern.trim();
        let normalized = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if normalized.is_empty()
            || normalized.len() > 253
            || normalized.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(SyncError::InvalidPolicy);
        }
        normalized
    } else {
        pattern
    };
    let line = if no_resolve {
        format!("{kind},{pattern},{action},no-resolve")
    } else {
        format!("{kind},{pattern},{action}")
    };
    let rule = parse_clash_rule_line(&line).ok_or(SyncError::InvalidPolicy)?;
    if rule.action != action
        || rule.no_resolve != no_resolve
        || matches!(&rule.matcher, RuleMatcher::DstPortRange(start, end) if start > end)
    {
        return Err(SyncError::InvalidPolicy);
    }
    Ok(rule)
}

fn signed_logical_matcher(kind: &str, pattern: &str) -> Result<RuleMatcher, SyncError> {
    // Supported grammar is exactly ((TYPE,arg),(TYPE,arg),...).
    // The current runtime supports atomic leaves only. Reject nested groups,
    // parentheses in a leaf, extra arguments and trailing separators rather
    // than applying a different matcher than the signed input describes.
    let mut rest = pattern
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(SyncError::InvalidPolicy)?
        .trim();
    let mut leaves = Vec::new();
    loop {
        let body = rest.strip_prefix('(').ok_or(SyncError::InvalidPolicy)?;
        let (leaf, tail) = body.split_once(')').ok_or(SyncError::InvalidPolicy)?;
        if leaf.contains('(') {
            return Err(SyncError::InvalidPolicy);
        }
        let (leaf_kind, arg) = leaf.split_once(',').ok_or(SyncError::InvalidPolicy)?;
        let rule = signed_atomic_rule(leaf_kind, arg, "REJECT", false)?;
        leaves.push(rule.matcher);
        let tail = tail.trim();
        if tail.is_empty() {
            break;
        }
        rest = tail
            .strip_prefix(',')
            .ok_or(SyncError::InvalidPolicy)?
            .trim();
        if rest.is_empty() {
            return Err(SyncError::InvalidPolicy);
        }
    }
    match kind {
        "AND" => Ok(RuleMatcher::And(leaves)),
        "OR" => Ok(RuleMatcher::Or(leaves)),
        "NOT" if leaves.len() == 1 => Ok(RuleMatcher::Not(Box::new(leaves.remove(0)))),
        _ => Err(SyncError::InvalidPolicy),
    }
}

fn compile_signed_rules(eff: &EffectivePolicy) -> Result<CompiledRuleEngine, SyncError> {
    // SyncedRule is structured. A malformed field must not change the parsed
    // action, lose a rule, or silently turn a Reject into the default route.
    if eff.default_action.trim().is_empty()
        || eff.default_action.contains(',')
        || eff.default_action.chars().any(char::is_control)
    {
        return Err(SyncError::InvalidPolicy);
    }
    let mut parsed = Vec::with_capacity(eff.proxy_rules.len());
    for rule in &eff.proxy_rules {
        let kind = rule.kind.trim().to_ascii_uppercase();
        let action = rule.action.trim();
        if action.is_empty() || action.contains(',') || rule.action.chars().any(char::is_control) {
            return Err(SyncError::InvalidPolicy);
        }
        let compiled = match kind.as_str() {
            "MATCH" if rule.pattern.trim().is_empty() && !rule.no_resolve => ProxyRule {
                matcher: RuleMatcher::MatchAll,
                action: action.to_string(),
                no_resolve: false,
            },
            "MATCH" => return Err(SyncError::InvalidPolicy),
            "AND" | "OR" | "NOT" if !rule.no_resolve => ProxyRule {
                matcher: signed_logical_matcher(&kind, &rule.pattern)?,
                action: action.to_string(),
                no_resolve: false,
            },
            "AND" | "OR" | "NOT" => return Err(SyncError::InvalidPolicy),
            _ => signed_atomic_rule(&kind, &rule.pattern, action, rule.no_resolve)?,
        };
        parsed.push(compiled);
    }
    Ok(CompiledRuleEngine::compile(parsed))
}

fn compute_flow_hash(target: &TargetAddr) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(target.host.as_bytes());
    hasher.update(&target.port.to_be_bytes());
    let digest = hasher.finalize();
    let bytes: [u8; 8] = digest.as_bytes()[..8].try_into().expect("8 bytes");
    u64::from_le_bytes(bytes)
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            this.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn resolve_fake_ip_domain(fake_ip_pool: &SharedFakeIpPool, ip: IpAddr) -> Option<String> {
    let pool = fake_ip_pool.read().ok().and_then(|g| g.clone())?;
    let guard = pool.read().await;
    match ip {
        IpAddr::V4(v4) => guard.lookup_v4(v4.octets()).map(str::to_owned),
        IpAddr::V6(v6) => guard.lookup_v6(v6.octets()).map(str::to_owned),
    }
}

async fn send_http_error<S: AsyncWrite + Unpin>(
    client: &mut S,
    is_http_connect: bool,
    status_line: &[u8],
) {
    if is_http_connect {
        let _ = client.write_all(status_line).await;
        let _ = client.flush().await;
    }
}

async fn send_http_established<S: AsyncWrite + Unpin>(
    client: &mut S,
    is_http_connect: bool,
) -> io::Result<()> {
    if is_http_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
    }
    Ok(())
}

enum Socks5Request {
    Connect(TargetAddr),
    UdpAssociate { client_hint: SocketAddr },
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    mut client: TcpStream,
    listen_addr: SocketAddr,
    policy: Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: Arc<RwLock<Vec<ExitCandidate>>>,
    mesh_bridge: Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>>,
    fake_ip_pool: SharedFakeIpPool,
    rr_counter: Arc<AtomicU64>,
    health: HealthCache,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;

    let (mut target, is_socks5) = if first[0] == 0x05 {
        match accept_socks5_request(&mut client).await? {
            Socks5Request::Connect(t) => (t, true),
            Socks5Request::UdpAssociate { client_hint } => {
                return handle_socks5_udp_associate(
                    client,
                    listen_addr,
                    client_hint,
                    policy,
                    outbounds,
                    exits,
                    fake_ip_pool,
                    rr_counter,
                    health,
                    shutdown_rx,
                )
                .await;
            }
        }
    } else {
        (parse_http_connect(&mut client, first[0]).await?, false)
    };
    let is_http_connect = !is_socks5;

    // 1. 优先执行 FakeIP 反查：命中后还原真实域名、清空 synthetic dst_ip 并跳过 80ms SNI peek。
    let parsed_ip = target.host.parse::<IpAddr>().ok();
    let fake_domain = match parsed_ip {
        Some(ip) => resolve_fake_ip_domain(&fake_ip_pool, ip).await,
        None => None,
    };

    let (effective_domain_owned, effective_dst_ip) = if let Some(real_domain) = fake_domain {
        target = TargetAddr::new(real_domain.clone(), target.port);
        (Some(real_domain), None)
    } else {
        // 2. 未命中 FakeIP 且目标是 IP 字面量时，尝试非阻塞嗅探首包 TLS SNI / HTTP Host（仅 peek）。
        let mut sniffed_domain: Option<String> = None;
        if is_socks5 && parsed_ip.is_some() {
            let mut peek_buf = [0u8; 1024];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(80), client.peek(&mut peek_buf)).await
            {
                sniffed_domain = sniff_tcp(&peek_buf[..n]).map(|s| s.host().to_string());
            }
        }
        let dom = sniffed_domain.or_else(|| {
            if parsed_ip.is_none() {
                Some(target.host.clone())
            } else {
                None
            }
        });
        (dom, parsed_ip)
    };

    decide_and_relay_stream(
        client,
        is_http_connect,
        target,
        effective_domain_owned.as_deref(),
        effective_dst_ip,
        &policy,
        &outbounds,
        &exits,
        &mesh_bridge,
        &path_runtime,
        &rr_counter,
        &health,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn decide_and_relay_stream<S>(
    mut client: S,
    is_http_connect: bool,
    target: TargetAddr,
    domain: Option<&str>,
    dst_ip: Option<IpAddr>,
    policy: &Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: &Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: &Arc<RwLock<Vec<ExitCandidate>>>,
    mesh_bridge: &Arc<RwLock<Option<Arc<dyn MeshBridge>>>>,
    path_runtime: &Arc<RwLock<Option<OptimalPathRuntime>>>,
    rr_counter: &Arc<AtomicU64>,
    health: &HealthCache,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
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
    let flow_hash = compute_flow_hash(&target);
    let rr_seq = rr_counter.fetch_add(1, Ordering::Relaxed);
    let decision = policy.read().await.decide_with_rr(
        &ctx,
        UidTrustState::NotRequired,
        &e_snap,
        &h_snap,
        flow_hash,
        rr_seq,
    );

    match decision {
        UnifiedDecision::Direct => {
            let maybe_plan = select_runtime_plan(path_runtime, None).await;
            if let Some(plan) = maybe_plan {
                return dial_planned_path(
                    client,
                    is_http_connect,
                    target,
                    plan,
                    OutboundSpec::Direct,
                    Arc::clone(path_runtime),
                )
                .await;
            }
            let mut upstream = match dial_outbound(&OutboundSpec::Direct, &target).await {
                Ok(s) => s,
                Err(e) => {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    )
                    .await;
                    return Err(e);
                }
            };
            send_http_established(&mut client, is_http_connect).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::ProxyOutbound(chain) => {
            if chain.is_empty() {
                send_http_error(
                    &mut client,
                    is_http_connect,
                    b"HTTP/1.1 403 Forbidden\r\n\r\n",
                )
                .await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "empty proxy outbound chain",
                ));
            }
            if chain.len() == 1 {
                let name = &chain[0];
                if name.eq_ignore_ascii_case("REJECT") || name.eq_ignore_ascii_case("REJECT-DROP") {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 403 Forbidden\r\n\r\n",
                    )
                    .await;
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "rejected by rule",
                    ));
                }
                if name.eq_ignore_ascii_case("DIRECT") {
                    let maybe_plan = select_runtime_plan(path_runtime, None).await;
                    if let Some(plan) = maybe_plan {
                        return dial_planned_path(
                            client,
                            is_http_connect,
                            target,
                            plan,
                            OutboundSpec::Direct,
                            Arc::clone(path_runtime),
                        )
                        .await;
                    }
                    let mut upstream = match dial_outbound(&OutboundSpec::Direct, &target).await {
                        Ok(s) => s,
                        Err(e) => {
                            send_http_error(
                                &mut client,
                                is_http_connect,
                                b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                            )
                            .await;
                            return Err(e);
                        }
                    };
                    send_http_established(&mut client, is_http_connect).await?;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    return Ok(());
                }
                let Some(spec) = outbounds.read().await.get(name).cloned() else {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    )
                    .await;
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("unknown outbound: {name}"),
                    ));
                };
                let maybe_plan = select_runtime_plan(path_runtime, Some(name)).await;
                if let Some(plan) = maybe_plan {
                    return dial_planned_path(
                        client,
                        is_http_connect,
                        target,
                        plan,
                        spec,
                        Arc::clone(path_runtime),
                    )
                    .await;
                }
                let mut upstream = match dial_outbound(&spec, &target).await {
                    Ok(s) => s,
                    Err(e) => {
                        send_http_error(
                            &mut client,
                            is_http_connect,
                            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                        )
                        .await;
                        return Err(e);
                    }
                };
                send_http_established(&mut client, is_http_connect).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                return Ok(());
            }

            // 有序多跳代理链（A -> B -> ... -> target）：逐跳校验且禁止环路，绝不截断为单跳。
            let specs: Vec<OutboundSpec> = {
                let ob_guard = outbounds.read().await;
                let mut seen_hops = std::collections::BTreeSet::new();
                let mut resolved = Vec::with_capacity(chain.len());
                for hop_name in &chain {
                    if !seen_hops.insert(hop_name.as_str()) {
                        drop(ob_guard);
                        send_http_error(
                            &mut client,
                            is_http_connect,
                            b"HTTP/1.1 403 Forbidden\r\n\r\n",
                        )
                        .await;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("cyclic duplicate hop {hop_name} in multi-hop proxy chain"),
                        ));
                    }
                    if hop_name.eq_ignore_ascii_case("REJECT")
                        || hop_name.eq_ignore_ascii_case("REJECT-DROP")
                        || hop_name.eq_ignore_ascii_case("DIRECT")
                    {
                        drop(ob_guard);
                        send_http_error(
                            &mut client,
                            is_http_connect,
                            b"HTTP/1.1 403 Forbidden\r\n\r\n",
                        )
                        .await;
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("illegal hop {hop_name} inside multi-hop proxy chain"),
                        ));
                    }
                    let Some(spec) = ob_guard.get(hop_name).cloned() else {
                        drop(ob_guard);
                        send_http_error(
                            &mut client,
                            is_http_connect,
                            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                        )
                        .await;
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("unknown outbound in proxy chain: {hop_name}"),
                        ));
                    };
                    resolved.push(spec);
                }
                resolved
            };
            let mut upstream = match dial_outbound_chain(&specs, &target).await {
                Ok(s) => s,
                Err(e) => {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    )
                    .await;
                    return Err(e);
                }
            };
            send_http_established(&mut client, is_http_connect).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::MeshInternal => {
            let Some(bridge) = mesh_bridge.read().await.clone() else {
                send_http_error(
                    &mut client,
                    is_http_connect,
                    b"HTTP/1.1 403 Forbidden\r\n\r\n",
                )
                .await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mesh internal/exit route must use mesh data plane",
                ));
            };
            // 桥接失败严格 fail-closed，绝不降级 Direct。
            let mut upstream = match bridge.dial(MeshDialTarget::Internal(target)).await {
                Ok(s) => s,
                Err(e) => {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    )
                    .await;
                    return Err(e);
                }
            };
            send_http_established(&mut client, is_http_connect).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::MeshExit(exit_id) => {
            let Some(bridge) = mesh_bridge.read().await.clone() else {
                send_http_error(
                    &mut client,
                    is_http_connect,
                    b"HTTP/1.1 403 Forbidden\r\n\r\n",
                )
                .await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mesh internal/exit route must use mesh data plane",
                ));
            };
            // 桥接失败严格 fail-closed，绝不降级 Direct。
            let mut upstream = match bridge.dial(MeshDialTarget::Exit { exit_id, target }).await {
                Ok(s) => s,
                Err(e) => {
                    send_http_error(
                        &mut client,
                        is_http_connect,
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                    )
                    .await;
                    return Err(e);
                }
            };
            send_http_established(&mut client, is_http_connect).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
        UnifiedDecision::RejectByRule | UnifiedDecision::RejectFailClosed(_) => {
            send_http_error(
                &mut client,
                is_http_connect,
                b"HTTP/1.1 403 Forbidden\r\n\r\n",
            )
            .await;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked by unified policy: {decision:?}"),
            ))
        }
    }
}

/// RFC 1928 §7 入站 SOCKS5 UDP ASSOCIATE 中继（仅回环绑定，受统一策略与 FakeIP 反查约束）。
#[allow(clippy::too_many_arguments)]
async fn handle_socks5_udp_associate(
    mut client_tcp: TcpStream,
    listen_addr: SocketAddr,
    client_hint: SocketAddr,
    policy: Arc<RwLock<UnifiedPolicyEngine>>,
    outbounds: Arc<RwLock<BTreeMap<String, OutboundSpec>>>,
    exits: Arc<RwLock<Vec<ExitCandidate>>>,
    fake_ip_pool: SharedFakeIpPool,
    rr_counter: Arc<AtomicU64>,
    health: HealthCache,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    // 仅绑定回环接口（127.0.0.1:0 或 [::1]:0），绝不暴露通配地址。
    let udp_bind = SocketAddr::new(listen_addr.ip(), 0);
    let udp_relay = UdpSocket::bind(udp_bind).await?;
    let bound_addr = udp_relay.local_addr()?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match bound_addr.ip() {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bound_addr.port().to_be_bytes());
    client_tcp.write_all(&reply).await?;
    client_tcp.flush().await?;

    let (reply_tx, mut reply_rx) = mpsc::channel::<(TargetAddr, Vec<u8>)>(UDP_REPLY_CHAN_CAP);
    let mut sessions: HashMap<String, (BoxedProxyUdpSocket, tokio::task::JoinHandle<()>)> =
        HashMap::new();
    let mut fake_reverse: HashMap<String, TargetAddr> = HashMap::new();
    let mut pinned_client: Option<SocketAddr> = None;
    let mut rx_buf = vec![0u8; 65535];
    let mut ctl_buf = [0u8; 16];

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            ctl = client_tcp.read(&mut ctl_buf) => {
                match ctl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            maybe_reply = reply_rx.recv() => {
                let Some((src_target, payload)) = maybe_reply else {
                    break;
                };
                let Some(client_udp_addr) = pinned_client else {
                    continue;
                };
                let wire_src = fake_reverse
                    .get(&src_target.host_port())
                    .cloned()
                    .unwrap_or(src_target);
                if let Ok(addr_bytes) = wire_src.encode_socks_addr() {
                    let mut pkt = Vec::with_capacity(3 + addr_bytes.len() + payload.len());
                    pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                    pkt.extend_from_slice(&addr_bytes);
                    pkt.extend_from_slice(&payload);
                    let _ = udp_relay.send_to(&pkt, client_udp_addr).await;
                }
            }
            recv_res = udp_relay.recv_from(&mut rx_buf) => {
                let Ok((n, src_peer)) = recv_res else {
                    break;
                };
                if !src_peer.ip().is_loopback() {
                    continue;
                }
                if client_hint.port() != 0 && !client_hint.ip().is_unspecified() && src_peer.ip() != client_hint.ip() {
                    continue;
                }
                match pinned_client {
                    None => pinned_client = Some(src_peer),
                    Some(pinned) if pinned != src_peer => continue,
                    Some(_) => {}
                }
                if n < 4 || rx_buf[0] != 0x00 || rx_buf[1] != 0x00 || rx_buf[2] != 0x00 {
                    // Reject malformed RSV or fragmented UDP (FRAG != 0) per RFC 1928 §7.
                    continue;
                }
                let Ok((wire_dst, consumed)) = decode_socks5_addr_bytes(&rx_buf[3..n]) else {
                    continue;
                };
                if wire_dst.port == 0 {
                    continue;
                }
                let payload = &rx_buf[3 + consumed..n];
                let parsed_ip = wire_dst.host.parse::<IpAddr>().ok();
                let fake_domain = match parsed_ip {
                    Some(ip) => resolve_fake_ip_domain(&fake_ip_pool, ip).await,
                    None => None,
                };
                let (effective_target, domain_owned, effective_ip) = if let Some(real_domain) = fake_domain {
                    let eff = TargetAddr::new(real_domain.clone(), wire_dst.port);
                    if fake_reverse.len() >= MAX_FAKE_IP_UDP_REVERSE_ENTRIES && !fake_reverse.contains_key(&eff.host_port()) {
                        if let Some(evict) = fake_reverse.keys().next().cloned() {
                            fake_reverse.remove(&evict);
                        }
                    }
                    fake_reverse.insert(eff.host_port(), wire_dst.clone());
                    (eff, Some(real_domain), None)
                } else {
                    let dom = if parsed_ip.is_none() {
                        Some(wire_dst.host.clone())
                    } else {
                        sniff_udp(payload).map(|s| s.host().to_string())
                    };
                    (wire_dst.clone(), dom, parsed_ip)
                };

                let ctx = MatchContext {
                    domain: domain_owned.as_deref(),
                    dst_ip4: match effective_ip {
                        Some(IpAddr::V4(ip)) => Some(ip.octets()),
                        _ => None,
                    },
                    dst_ip6: match effective_ip {
                        Some(IpAddr::V6(ip)) => Some(ip.octets()),
                        _ => None,
                    },
                    dst_port: effective_target.port,
                    src_ip4: None,
                    network: Some(NetworkProto::Udp),
                    process_name: None,
                    app_package: None,
                    geo_site_tags: &[],
                    geo_ip_code: None,
                };
                let h_snap = health.snapshot().await;
                let e_snap = exits.read().await.clone();
                let flow_hash = compute_flow_hash(&effective_target);
                let rr_seq = rr_counter.fetch_add(1, Ordering::Relaxed);
                let decision = policy.read().await.decide_with_rr(
                    &ctx,
                    UidTrustState::NotRequired,
                    &e_snap,
                    &h_snap,
                    flow_hash,
                    rr_seq,
                );

                let chosen: Option<(String, OutboundSpec)> = match decision {
                    UnifiedDecision::Direct => Some(("__DIRECT__".to_string(), OutboundSpec::Direct)),
                    UnifiedDecision::ProxyOutbound(chain) if chain.len() == 1 => {
                        let name = &chain[0];
                        if name.eq_ignore_ascii_case("REJECT") || name.eq_ignore_ascii_case("REJECT-DROP") {
                            None
                        } else if name.eq_ignore_ascii_case("DIRECT") {
                            Some(("__DIRECT__".to_string(), OutboundSpec::Direct))
                        } else {
                            let spec_opt = outbounds.read().await.get(name).cloned();
                            match spec_opt {
                                Some(spec) if !spec.is_quarantined() => {
                                    let key = if matches!(spec, OutboundSpec::VlessTls { .. } | OutboundSpec::VlessReality { .. }) {
                                        format!("{name}@{}", effective_target.host_port())
                                    } else {
                                        name.clone()
                                    };
                                    Some((key, spec))
                                }
                                _ => None,
                            }
                        }
                    }
                    // Multi-hop UDP, Reject, MeshInternal/MeshExit -> drop fail-closed (never downgrade to Direct).
                    _ => None,
                };

                let Some((sess_key, spec)) = chosen else {
                    continue;
                };

                if !sessions.contains_key(&sess_key) {
                    if sessions.len() >= MAX_UDP_SESSIONS_PER_ASSOC {
                        continue;
                    }
                    let Ok(udp_sock) = dial_outbound_udp(&spec, &effective_target).await else {
                        continue;
                    };
                    let sock_reader = Arc::clone(&udp_sock);
                    let rtx = reply_tx.clone();
                    let handle = tokio::spawn(async move {
                        while let Ok((data, src)) = sock_reader.recv_from().await {
                            if rtx.send((src, data)).await.is_err() {
                                break;
                            }
                        }
                    });
                    sessions.insert(sess_key.clone(), (udp_sock, handle));
                }

                if let Some((sock, _)) = sessions.get(&sess_key) {
                    let _ = sock.send_to(payload, &effective_target).await;
                }
            }
        }
    }

    for (_, (_, handle)) in sessions.drain() {
        handle.abort();
    }
    Ok(())
}

async fn select_runtime_plan(
    path_runtime: &Arc<RwLock<Option<OptimalPathRuntime>>>,
    allowed_proxy: Option<&str>,
) -> Option<PlanDecision> {
    let mut guard = path_runtime.write().await;
    let rt = guard.as_mut()?;
    let now_ms = rt.now_ms();
    let scoped: Vec<PathCandidate> = rt
        .candidates
        .iter()
        .filter(|c| match (&c.kind, allowed_proxy) {
            (EgressKind::SelfDirect, None) => true,
            (EgressKind::ProxyOutbound { name }, Some(allowed)) => name == allowed,
            _ => false,
        })
        .cloned()
        .collect();
    if scoped.is_empty() {
        return None;
    }
    let plan = select_optimal_path(
        &PathHardConstraints::default(),
        &scoped,
        rt.tracker.snapshot(),
        FlowKind::Interactive,
        rt.active.as_ref(),
        now_ms,
        &rt.cfg,
    );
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

async fn dial_planned_path<S>(
    mut client: S,
    is_http_connect: bool,
    target: TargetAddr,
    plan: PlanDecision,
    spec: OutboundSpec,
    path_runtime: Arc<RwLock<Option<OptimalPathRuntime>>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let candidate_id = match plan {
        PlanDecision::Selected { candidate_id, .. } => candidate_id,
        PlanDecision::FailClosed { reason } => {
            send_http_error(
                &mut client,
                is_http_connect,
                b"HTTP/1.1 403 Forbidden\r\n\r\n",
            )
            .await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("path planner fail-closed: {reason:?}"),
            ));
        }
    };

    let t0 = Instant::now();
    let dial_res = dial_outbound(&spec, &target).await;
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
            send_http_established(&mut client, is_http_connect).await?;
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
            send_http_error(
                &mut client,
                is_http_connect,
                b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
            )
            .await;
            Err(err)
        }
    }
}

async fn accept_socks5_request(client: &mut TcpStream) -> io::Result<Socks5Request> {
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
    if hdr[0] != 0x05 || !matches!(hdr[1], 0x01 | 0x03) {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only socks5 CONNECT and UDP ASSOCIATE supported",
        ));
    }
    let cmd = hdr[1];
    let (host, parsed_ip) = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            let ip = Ipv4Addr::from(b);
            (ip.to_string(), Some(IpAddr::V4(ip)))
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(b);
            (ip.to_string(), Some(IpAddr::V6(ip)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            client.read_exact(&mut b).await?;
            let dom = String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?;
            (dom, None)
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

    if cmd == 0x03 {
        let hint_ip = parsed_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        return Ok(Socks5Request::UdpAssociate {
            client_hint: SocketAddr::new(hint_ip, port),
        });
    }

    // 回复成功，使客户端发送首包（供非阻塞 SNI 嗅探）
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(Socks5Request::Connect(TargetAddr::new(host, port)))
}

async fn parse_http_connect(client: &mut TcpStream, first_byte: u8) -> io::Result<TargetAddr> {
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
    Ok(TargetAddr::new(host, port))
}

#[cfg(test)]
mod signed_policy_atomic_tests {
    use super::*;
    use nexus_proxy_core::policy_sync::{
        GlobalPolicySnapshot, LocalPolicyOverride, LocalPowerProfile,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[tokio::test]
    async fn cancelled_policy_update_keeps_revision_and_allows_retry() {
        let engine = NativeProxyEngine::bind(
            "127.0.0.1:0".parse().unwrap(),
            UnifiedPolicyEngine {
                global_reject_suffixes: vec!["old.invalid".to_string()],
                global_r107_domain_rules: vec![],
                r107_policies: BTreeMap::new(),
                app_cross_rules: vec![],
                app_whole_rules: BTreeMap::new(),
                proxy_groups: BTreeMap::new(),
                selected_overrides: BTreeMap::new(),
                clash_engine: CompiledRuleEngine::compile(vec![]),
                default_action: "REJECT".to_string(),
            },
            BTreeMap::new(),
            vec![],
            HealthCache::new(),
        )
        .await
        .unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[0x43; 32]).unwrap();
        let signer_pub: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();
        engine
            .attach_policy_sync(PolicySyncState::new(
                "atomic-test",
                [signer_pub],
                LocalPolicyOverride::new("local", LocalPowerProfile::UltraSaveLeaf),
            ))
            .await;
        let signed = SignedPolicyEnvelope::sign(
            GlobalPolicySnapshot {
                network_id: "atomic-test".to_string(),
                revision: 1,
                issued_at_ms: 1,
                reject_suffixes: vec!["new.invalid".to_string()],
                r107_fixed_exit_rules: BTreeMap::new(),
                r107_region_rules: BTreeMap::new(),
                proxy_rules: vec![],
                default_action: "REJECT".to_string(),
            },
            &signer,
        )
        .unwrap();

        // Hold the last lock and poll exactly once: a pending update must
        // not publish its revision before the engine can publish live rules.
        let live = engine.policy.write().await;
        let mut update = Box::pin(engine.apply_signed_policy(&signed));
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(update.as_mut().poll(cx).is_pending())
            })
            .await
        );
        drop(update);
        assert_eq!(live.global_reject_suffixes, vec!["old.invalid".to_string()]);
        drop(live);
        assert_eq!(engine.synced_policy_revision().await, 0);

        engine.apply_signed_policy(&signed).await.unwrap();
        assert_eq!(engine.synced_policy_revision().await, 1);
        assert_eq!(
            engine.policy.read().await.global_reject_suffixes,
            vec!["new.invalid".to_string()]
        );
    }
}
