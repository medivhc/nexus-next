//! 中继池与碰头服务池（R127–R130）：多候选中继的探测、成员中继的准入、多碰头服务的发布与查询。

use crate::egress_proxy::{self, ProxyEndpoint};
use crate::rendezvous;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, Watcher};
use nexus_core_proto::NodeId;
use nexus_fabric::{EndpointProbe, RendezvousRuntime};
use nexus_wire::connectivity::ProbeStep;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PROBE_ALPN: &[u8] = b"nexus/relay-probe/1";
/// 单个探测步骤的上限。
const PROBE_STEP_TIMEOUT: Duration = Duration::from_secs(8);
/// 成员中继上每台设备的并发连接上限。
pub const RELAY_MAX_CONNECTIONS_PER_NODE: usize = 8;

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn step(name: &str, ok: bool, started: Instant, detail: impl Into<String>) -> ProbeStep {
    ProbeStep { name: name.into(), ok, elapsed_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32), detail: detail.into() }
}

/// 中继地址的主机和端口（http 默认 80，https 默认 443）。
fn host_port(url: &RelayUrl) -> Option<(String, u16)> {
    let host = url.host_str()?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port_or_known_default()?;
    Some((host, port))
}

/// 探测一个中继（R128）：
/// 1. `tcp`：TCP 握手；
/// 2. `relay_handshake`：两个临时端点以它为唯一中继完成 TLS（https 时）与中继握手、分配到它；
/// 3. `relay_forward`：两个只经中继的临时端点之间一次真实的端到端加密往返。
pub async fn probe_relay(url: &str, seeds: [[u8; 32]; 2], extra_roots: &[rustls_pki_types::CertificateDer<'static>], proxy: Option<&ProxyEndpoint>) -> EndpointProbe {
    let mut steps = Vec::new();
    let url: RelayUrl = match url.parse() {
        Ok(u) => u,
        Err(e) => {
            steps.push(ProbeStep { name: "parse".into(), ok: false, elapsed_ms: None, detail: format!("地址无效：{e}") });
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    };
    let Some((host, port)) = host_port(&url) else {
        steps.push(ProbeStep { name: "parse".into(), ok: false, elapsed_ms: None, detail: "地址里没有主机".into() });
        return EndpointProbe { ok: false, steps, rtt_ms: None };
    };
    let step_timeout = egress_proxy::probe_timeout(proxy, PROBE_STEP_TIMEOUT);
    let started = Instant::now();
    match tokio::time::timeout(step_timeout, egress_proxy::connect(proxy, &host, port)).await {
        Ok(Ok(_)) => steps.push(step("tcp", true, started, format!("{host}:{port}"))),
        Ok(Err(e)) => {
            steps.push(step("tcp", false, started, format!("{host}:{port}：{e}")));
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
        Err(_) => {
            steps.push(step("tcp", false, started, format!("{host}:{port}：超时（黑洞或被丢弃）")));
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    }
    let started = Instant::now();
    let bind = |seed: [u8; 32]| {
        let url = url.clone();
        async move {
            let mut b = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::from_bytes(&seed))
                .alpns(vec![PROBE_ALPN.to_vec()])
                .relay_mode(RelayMode::Custom(iroh::RelayMap::from(iroh::RelayConfig::new(url, None))))
                .clear_ip_transports();
            if !extra_roots.is_empty() {
                b = b.ca_tls_config(iroh::tls::CaTlsConfig::embedded().with_extra_roots(extra_roots.to_vec()));
            }
            if let Some(proxy) = proxy {
                b = b.proxy_url(proxy.url());
            }
            b.bind().await.map_err(io_err)
        }
    };
    let (a, b) = match tokio::join!(bind(seeds[0]), bind(seeds[1])) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            steps.push(step("relay_handshake", false, started, format!("临时端点创建失败：{e}")));
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    };
    let homed = |ep: &Endpoint| {
        let mut w = ep.home_relay_status();
        async move {
            loop {
                let v = w.get();
                if v.iter().any(|s| s.is_connected()) {
                    return Ok(());
                }
                if let Some(err) = v.iter().find_map(|s| s.last_error().map(|e| format!("{e:#}"))) {
                    return Err(err);
                }
                if w.updated().await.is_err() {
                    return Err("端点已关闭".to_string());
                }
            }
        }
    };
    let handshake = tokio::time::timeout(step_timeout, async { tokio::try_join!(homed(&a), homed(&b)) }).await;
    match handshake {
        Ok(Ok(_)) => steps.push(step("relay_handshake", true, started, "两个临时端点都以它为 home relay")),
        Ok(Err(e)) => {
            steps.push(step("relay_handshake", false, started, e));
            a.close().await;
            b.close().await;
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
        Err(_) => {
            steps.push(step("relay_handshake", false, started, "超时：中继没有完成握手（TLS 或中继协议）"));
            a.close().await;
            b.close().await;
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    }
    let started = Instant::now();
    let server = async {
        let incoming = b.accept().await.ok_or_else(|| io_err("端点关闭"))?;
        let conn = incoming.await.map_err(io_err)?;
        let (mut send, mut recv) = conn.accept_bi().await.map_err(io_err)?;
        let mut buf = [0u8; 16];
        recv.read_exact(&mut buf).await.map_err(io_err)?;
        send.write_all(&buf).await.map_err(io_err)?;
        send.finish().map_err(io_err)?;
        conn.closed().await;
        Ok::<_, io::Error>(())
    };
    let client = async {
        let addr = EndpointAddr::new(b.id()).with_relay_url(url.clone());
        let conn = a.connect(addr, PROBE_ALPN).await.map_err(io_err)?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(io_err)?;
        let ping = Instant::now();
        send.write_all(b"nexus-relay-prob").await.map_err(io_err)?;
        let mut buf = [0u8; 16];
        recv.read_exact(&mut buf).await.map_err(io_err)?;
        let rtt = ping.elapsed();
        conn.close(0u32.into(), b"done");
        if &buf != b"nexus-relay-prob" {
            return Err(io_err("回显内容不一致"));
        }
        Ok(rtt)
    };
    let forward = tokio::time::timeout(step_timeout, async {
        tokio::select! {
            r = client => r,
            r = server => r.and(Err(io_err("对端提前结束"))),
        }
    })
    .await;
    let result = match forward {
        Ok(Ok(rtt)) => {
            let ms = rtt.as_millis().min(u32::MAX as u128) as u32;
            steps.push(step("relay_forward", true, started, format!("端到端加密往返 {ms}ms")));
            EndpointProbe { ok: true, steps, rtt_ms: Some(ms) }
        }
        Ok(Err(e)) => {
            steps.push(step("relay_forward", false, started, format!("转发失败：{e}")));
            EndpointProbe { ok: false, steps, rtt_ms: None }
        }
        Err(_) => {
            steps.push(step("relay_forward", false, started, "超时：中继没有转发数据（可能拒绝了未授权端点）"));
            EndpointProbe { ok: false, steps, rtt_ms: None }
        }
    };
    a.close().await;
    b.close().await;
    result
}

/// 成员中继的准入名单（R129）：名册里的设备和管理设备临时准入的探测端点。
#[derive(Clone, Debug, Default)]
pub struct Admission {
    inner: Arc<Mutex<AdmissionInner>>,
}

#[derive(Debug, Default)]
struct AdmissionInner {
    members: HashSet<[u8; 32]>,
    probes: HashMap<[u8; 32], Instant>,
    connections: HashMap<[u8; 32], usize>,
    serving: bool,
    denied: u64,
    last_denied: Option<String>,
}

impl Admission {
    pub fn set_members(&self, members: &[NodeId]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.members = members.iter().map(|n| n.0).collect();
    }

    pub fn admit_probe(&self, keys: &[NodeId], ttl: Duration) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let until = Instant::now() + ttl;
        let now = Instant::now();
        g.probes.retain(|_, t| *t > now);
        for k in keys {
            g.probes.insert(k.0, until);
        }
    }

    /// 是否准入 `id`：名册成员或未过期的探测端点，且没有超过每台设备的连接上限。
    pub fn check(&self, id: [u8; 32]) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let member = g.members.contains(&id);
        let probe = g.probes.get(&id).is_some_and(|t| *t > now);
        let result = if !member && !probe {
            Err("不是本网络名册里的设备：成员中继不提供匿名转发".to_string())
        } else if g.connections.get(&id).copied().unwrap_or(0) >= RELAY_MAX_CONNECTIONS_PER_NODE {
            Err(format!("超过每台设备 {RELAY_MAX_CONNECTIONS_PER_NODE} 条中继连接的上限"))
        } else {
            *g.connections.entry(id).or_insert(0) += 1;
            Ok(())
        };
        if let Err(e) = &result {
            g.denied += 1;
            g.last_denied = Some(format!("{}：{e}", NodeId(id).short()));
        }
        result
    }

    fn release(&self, id: [u8; 32]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = g.connections.get_mut(&id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.connections.remove(&id);
            }
        }
    }

    /// (拒绝次数, 最近一次拒绝)
    pub fn denials(&self) -> (u64, Option<String>) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (g.denied, g.last_denied.clone())
    }

    /// 记录本机正在提供成员中继（`--serve-relay`），供 `relay ls` 与事件显示（R266）。
    pub(crate) fn mark_serving(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).serving = true;
    }

    pub(crate) fn clear_serving(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).serving = false;
    }

    pub fn serving(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).serving
    }
}

impl iroh_relay::server::AccessControl for Admission {
    async fn on_connect(&self, request: &iroh_relay::server::ClientRequest) -> iroh_relay::server::Access {
        match self.check(*request.endpoint_id().as_bytes()) {
            Ok(()) => iroh_relay::server::Access::Allow,
            Err(reason) => iroh_relay::server::Access::Deny { reason: Some(reason) },
        }
    }

    fn on_disconnect(&self, endpoint_id: iroh::EndpointId, _connection_id: iroh_relay::server::ConnectionId) {
        self.release(*endpoint_id.as_bytes());
    }
}

/// 设备自己运行的成员中继（`daemon --serve-relay`，R129）。
pub struct MemberRelay {
    server: iroh_relay::server::Server,
    admission: Admission,
}

impl MemberRelay {
    /// 在 `bind` 上以 http 提供中继，只准入 `admission` 里的端点。
    pub async fn spawn(bind: SocketAddr, admission: Admission) -> io::Result<Self> {
        let mut relay = iroh_relay::server::RelayConfig::new(bind);
        relay.access = Arc::new(admission.clone());
        let mut config = iroh_relay::server::ServerConfig::default();
        config.relay = Some(relay);
        let server = iroh_relay::server::Server::spawn(config).await.map_err(|error| {
            match error {
                iroh_relay::server::SpawnError::BindTcpListener { source, .. } => source,
                other => io_err(other),
            }
        })?;
        admission.mark_serving();
        Ok(Self { server, admission })
    }

    pub fn addr(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    pub async fn shutdown(self) {
        self.admission.clear_serving();
        let _ = self.server.shutdown().await;
    }
}

/// 碰头服务池里的一个服务（R130）。
pub(crate) struct RendezvousSlot {
    pub(crate) url: String,
    pub(crate) client: rendezvous::Client,
    pub(crate) ok_at: Option<Instant>,
    pub(crate) error: Option<(Instant, String)>,
}

impl RendezvousSlot {
    pub(crate) fn runtime(&self) -> RendezvousRuntime {
        RendezvousRuntime {
            url: self.url.clone(),
            ok_ago_ms: self.ok_at.map(|t| t.elapsed().as_millis() as u64),
            error: self.error.as_ref().map(|(t, e)| (t.elapsed().as_millis() as u64, e.clone())),
        }
    }
}

/// 碰头服务池：短加入码发布到全部服务，查询时并行，任意一个返回有效记录即可。
#[derive(Default)]
pub(crate) struct RendezvousPool {
    pub(crate) slots: Vec<RendezvousSlot>,
    /// 出站代理（R197）：PKARR 经 endpoint 代理出站，这里只定超时预算。
    pub(crate) proxy: Option<ProxyEndpoint>,
}

impl RendezvousPool {
    fn record(&mut self, url: &str, result: Result<(), String>) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.url == url) {
            match result {
                Ok(()) => slot.ok_at = Some(Instant::now()),
                Err(e) => slot.error = Some((Instant::now(), e)),
            }
        }
    }
}

/// 把 `data` 发布到池里的每个服务。至少一个成功即成功；全部失败时返回汇总的错误。
pub(crate) async fn pool_put(pool: &std::cell::RefCell<RendezvousPool>, seed: [u8; 32], data: Vec<u8>) -> io::Result<()> {
    let jobs: Vec<_> = {
        let p = pool.borrow();
        if p.slots.is_empty() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "启动时关闭了地址发现，也没有用 --rendezvous 指定"));
        }
        p.slots.iter().map(|s| (s.url.clone(), s.client.clone(), p.proxy.clone())).collect()
    };
    let results = futures_util::future::join_all(jobs.into_iter().map(|(url, client, proxy)| {
        let data = data.clone();
        async move { (url, tokio::time::timeout(egress_proxy::request_timeout(proxy.as_ref(), PROBE_STEP_TIMEOUT), client.put(seed, data)).await) }
    }))
    .await;
    let mut errors = Vec::new();
    let mut any = false;
    let mut p = pool.borrow_mut();
    for (url, r) in results {
        match r {
            Ok(Ok(())) => {
                any = true;
                p.record(&url, Ok(()));
            }
            Ok(Err(e)) => {
                errors.push(format!("{url}：{e}"));
                p.record(&url, Err(e.to_string()));
            }
            Err(_) => {
                errors.push(format!("{url}：超时"));
                p.record(&url, Err("超时".into()));
            }
        }
    }
    if any {
        Ok(())
    } else {
        Err(io_err(format!("所有碰头服务都失败：{}", errors.join("；"))))
    }
}

/// 并行查询池里的服务：第一个返回有效记录的即为结果；都没有记录时为 None；全部出错时报错。
pub(crate) async fn pool_get(pool: &std::cell::RefCell<RendezvousPool>, seed: [u8; 32]) -> io::Result<Option<Vec<u8>>> {
    let jobs: Vec<_> = {
        let p = pool.borrow();
        if p.slots.is_empty() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "启动时关闭了地址发现，也没有用 --rendezvous 指定"));
        }
        p.slots.iter().map(|s| (s.url.clone(), s.client.clone(), p.proxy.clone())).collect()
    };
    let mut pending: futures_util::stream::FuturesUnordered<_> = jobs
        .into_iter()
        .map(|(url, client, proxy)| async move { (url, tokio::time::timeout(egress_proxy::request_timeout(proxy.as_ref(), PROBE_STEP_TIMEOUT), client.get(seed)).await) })
        .collect();
    use futures_util::StreamExt;
    let mut errors = Vec::new();
    let mut none = false;
    while let Some((url, r)) = pending.next().await {
        match r {
            Ok(Ok(Some(data))) => {
                pool.borrow_mut().record(&url, Ok(()));
                return Ok(Some(data));
            }
            Ok(Ok(None)) => {
                pool.borrow_mut().record(&url, Ok(()));
                none = true;
            }
            Ok(Err(e)) => {
                pool.borrow_mut().record(&url, Err(e.to_string()));
                errors.push(format!("{url}：{e}"));
            }
            Err(_) => {
                pool.borrow_mut().record(&url, Err("超时".into()));
                errors.push(format!("{url}：超时"));
            }
        }
    }
    if none {
        Ok(None)
    } else {
        Err(io_err(format!("所有碰头服务都失败：{}", errors.join("；"))))
    }
}

/// 探测碰头服务（R130）：发布一条临时记录再查回来。
pub async fn probe_rendezvous(url: &str, ep: &Endpoint, seed: [u8; 32], proxy: Option<&ProxyEndpoint>) -> EndpointProbe {
    let mut steps = Vec::new();
    let client = match rendezvous::Client::new(url, ep) {
        Ok(c) => c,
        Err(e) => {
            steps.push(ProbeStep { name: "parse".into(), ok: false, elapsed_ms: None, detail: e.to_string() });
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    };
    let token = seed[..8].to_vec();
    let started = Instant::now();
    match tokio::time::timeout(egress_proxy::request_timeout(proxy, PROBE_STEP_TIMEOUT), client.put(seed, token.clone())).await {
        Ok(Ok(())) => steps.push(step("publish", true, started, "发布临时签名记录")),
        Ok(Err(e)) => {
            steps.push(step("publish", false, started, e.to_string()));
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
        Err(_) => {
            steps.push(step("publish", false, started, "超时"));
            return EndpointProbe { ok: false, steps, rtt_ms: None };
        }
    }
    let started = Instant::now();
    match tokio::time::timeout(egress_proxy::request_timeout(proxy, PROBE_STEP_TIMEOUT), client.get(seed)).await {
        Ok(Ok(Some(back))) if back == token => {
            let ms = started.elapsed().as_millis() as u32;
            steps.push(step("resolve", true, started, "查回同一条记录"));
            EndpointProbe { ok: true, steps, rtt_ms: Some(ms) }
        }
        Ok(Ok(_)) => {
            steps.push(step("resolve", false, started, "查回的记录不一致或不存在"));
            EndpointProbe { ok: false, steps, rtt_ms: None }
        }
        Ok(Err(e)) => {
            steps.push(step("resolve", false, started, e.to_string()));
            EndpointProbe { ok: false, steps, rtt_ms: None }
        }
        Err(_) => {
            steps.push(step("resolve", false, started, "超时"));
            EndpointProbe { ok: false, steps, rtt_ms: None }
        }
    }
}

/// 中继候选的健康状态（R127）：home relay 持续失败时把它暂时移出 RelayMap，让 iroh 立刻在其余候选里重选；
/// 被移出的候选按退避做 TCP 探测，恢复后放回。
#[derive(Default)]
pub(crate) struct RelayHealth {
    /// 全部配置的候选及优先级（R191，数值越小越优先）：启动参数与锚点在前（优先级 0），
    /// 连接配置下发的按优先级排序在后。
    pub(crate) configured: Vec<(RelayUrl, u8)>,
    /// 公共后备中继（`--relay default` 混用展开的，或签名配置里的公共地址）：
    /// 不进自有优先集，但计入故障切换的备选——自有中继全故障时隔离与
    /// assist 备用路径要能选到它们，否则单自建混用时后备形同虚设。
    pub(crate) fallback: Vec<RelayUrl>,
    pub(crate) hot_standby: bool,
    // A connection can use its peer's home, not our local home relay.
    pub(crate) connections: HashMap<usize, iroh::endpoint::WeakConnectionHandle>,
    pub(crate) failing_since: HashMap<RelayUrl, Instant>,
    /// home relay 自何时起持续 connected（R254：稳定满阈值后清 failing 计时，
    /// 避免陈旧 failing_since 让一次瞬时断开立刻触发隔离）。
    pub(crate) connected_since: HashMap<RelayUrl, Instant>,
    /// 经代理时不稳定断开（connected 未满稳定阈值就断）的累计（R254）：
    /// (首次不稳定断开时刻, 次数)。Connecting 状态不清这份计时，
    /// 否则 established flap（连上→断开→立即重连）永远攒不满 grace。
    pub(crate) flap: HashMap<RelayUrl, (Instant, u32)>,
    /// 被移出的候选 → (下次探测时间, 退避)。
    pub(crate) quarantined: HashMap<RelayUrl, (Instant, Duration)>,
    pub(crate) events: Vec<nexus_fabric::FabricEvent>,
    /// 连着、但 `/ping` 连续失败的次数（网络黑洞：连接还在，什么也过不去）。
    pub(crate) ping_failures: HashMap<RelayUrl, u32>,
    /// R288：因超出每端点 16 条上限而未连接的候选（含原因）。
    pub(crate) over_limit: Vec<PoolCandidate>,
    /// R288：已 pin 到 vendor 共享池、当前应保持连接的中继集合。
    pub(crate) pool_pinned: Vec<RelayUrl>,
    /// R288：当前登记在 Endpoint RelayMap 里的候选（隔离时移除、恢复时放回）。
    pub(crate) inserted: Vec<RelayUrl>,
}

impl RelayHealth {
    pub(crate) fn is_configured(&self, url: &RelayUrl) -> bool {
        self.configured.iter().any(|(u, _)| u == url)
    }

    /// 全部候选：自有在前（已按优先档排序）、公共后备在后。故障切换的备选从这里选。
    pub(crate) fn candidates(&self) -> Vec<RelayUrl> {
        let mut out: Vec<RelayUrl> = Vec::new();
        for url in self.configured.iter().map(|(u, _)| u).chain(self.fallback.iter()) {
            if !out.contains(url) {
                out.push(url.clone());
            }
        }
        out
    }

    pub(crate) fn is_candidate(&self, url: &RelayUrl) -> bool {
        self.is_configured(url) || self.fallback.contains(url)
    }
}

/// R288：每端点同时保持的活跃中继连接上限。超过的候选不连接，但在诊断中列出。
pub const RELAY_POOL_MAX_ACTIVE: usize = 16;
/// 中继持续失败多久后移出候选。
const RELAY_FAIL_GRACE: Duration = Duration::from_millis(1500);
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(2);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// home relay 的应用层健康检查间隔、超时和判定失败的连续次数。
const RELAY_PING_EVERY: Duration = Duration::from_millis(1500);
const RELAY_PING_TIMEOUT: Duration = Duration::from_millis(1500);
const RELAY_PING_FAILURES: u32 = 2;
/// connected 持续多久算稳定（R254）：稳定后清 failing 计时；未稳定就
/// 反复断开重连（flap）时保留计时，断开后能及时隔离而不是永远豁免。
const RELAY_CONNECTED_STABLE: Duration = Duration::from_secs(10);
/// flap 累计窗口（R254）：两次不稳定断开相隔超过窗口不算 flap，
/// 累计过期清掉，避免陈旧计数在数小时后误隔离。
const RELAY_FLAP_WINDOW: Duration = Duration::from_secs(60);

/// R288：一个候选中继在池选择阶段的状态（用于 relay ls / doctor 展示）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolCandidate {
    pub url: RelayUrl,
    pub priority: Option<u8>,
    pub fixed: bool,
    pub fallback: bool,
    pub over_limit: bool,
}

/// R288：按确定性顺序在 16 条活跃上限内选取自有中继与公共后备。
/// `config` 是签名连接配置下发的自有候选（按 `(priority, URL)` 排序且在本地候选之前），
/// `local` 是启动参数/锚点候选（同排序在配置之后）；`fallback` 是公共后备候选。
/// 公共后备占用的名额最多为 16，剩余名额给自有候选；超出的自有候选带原因列出。
pub(crate) fn select_pool(
    config: &[(RelayUrl, u8)],
    local: &[(RelayUrl, u8)],
    fallback: &[RelayUrl],
) -> (Vec<(RelayUrl, u8)>, Vec<RelayUrl>, Vec<PoolCandidate>) {
    let sort_list = |list: &[(RelayUrl, u8)]| {
        let mut v: Vec<(RelayUrl, u8)> = list.to_vec();
        v.sort_by(|(ua, pa), (ub, pb)| (*pa, ua.as_str()).cmp(&(*pb, ub.as_str())));
        v
    };
    let mut own: Vec<(RelayUrl, u8)> = Vec::new();
    let mut seen: HashSet<RelayUrl> = HashSet::new();
    for (url, priority) in sort_list(config).into_iter().chain(sort_list(local)) {
        if seen.insert(url.clone()) {
            own.push((url, priority));
        }
    }
    let mut fb: Vec<RelayUrl> = Vec::new();
    for url in fallback {
        if seen.insert(url.clone()) {
            fb.push(url.clone());
        }
    }
    let reserved = fb.len().min(RELAY_POOL_MAX_ACTIVE);
    let own_limit = RELAY_POOL_MAX_ACTIVE.saturating_sub(reserved);
    let active_own: Vec<(RelayUrl, u8)> = own.iter().take(own_limit).cloned().collect();
    let active_fb: Vec<RelayUrl> = fb.iter().take(reserved).cloned().collect();
    let mut over = Vec::new();
    for (url, priority) in own.into_iter().skip(own_limit) {
        over.push(PoolCandidate { url, priority: Some(priority), fixed: false, fallback: false, over_limit: true });
    }
    for url in fb.into_iter().skip(reserved) {
        over.push(PoolCandidate { url, priority: None, fixed: false, fallback: true, over_limit: true });
    }
    (active_own, active_fb, over)
}

/// 健康检查超时：经代理时 CONNECT+TLS 可能几秒，1.5 秒会把活中继误判死并隔离。
fn ping_timeout(proxy: Option<&ProxyEndpoint>) -> Duration {
    egress_proxy::probe_timeout(proxy, RELAY_PING_TIMEOUT)
}

fn health_event(kind: &'static str, url: &RelayUrl, result: &'static str, detail: Option<String>) -> nexus_fabric::FabricEvent {
    nexus_fabric::diag::emit(kind, nexus_fabric::diag::json!({ "relay": url.to_string(), "result": result, "detail": detail }));
    nexus_fabric::FabricEvent { kind, node: None, path: Some("relay"), candidate: Some(url.to_string()), result, detail }
}

async fn tcp_alive(url: &RelayUrl, proxy: Option<&ProxyEndpoint>) -> bool {
    let Some((host, port)) = host_port(url) else { return false };
    // 经代理时 CONNECT 本身就可能几秒（沙箱实测 6.41 秒），800ms 必然误判死。
    let budget = egress_proxy::probe_timeout(proxy, Duration::from_millis(800));
    matches!(tokio::time::timeout(budget, egress_proxy::connect(proxy, &host, port)).await, Ok(Ok(_)))
}

/// 一次优先档选择的结果（R191）：(优先档中继, 当前档优先级, 自有候选及优先级与隔离状态, 公共后备及隔离状态)。
/// 同一地址双来源时候选保留两条，靠 priority 区分（隔离按地址记，两条的 quarantined 相同）。
type PreferredSelection = (Vec<RelayUrl>, Option<u8>, Vec<(RelayUrl, u8, bool)>, Vec<(RelayUrl, bool)>);

/// 当前优先档的优先级数值（R191）：未被隔离的候选中最小的优先级；没有未隔离候选时为 `None`。
/// R269：只要还有未隔离的非 loopback 候选，loopback 候选不参与档位计算（不因同为 0 档而
/// 抢 home）；只有 loopback 候选可用时才退回 loopback（最后手段，展示层会明示）。
pub(crate) fn preferred_priority(configured: &[(RelayUrl, u8)], quarantined: &HashMap<RelayUrl, (Instant, Duration)>) -> Option<u8> {
    let external = has_unquarantined_non_loopback(configured, quarantined);
    configured
        .iter()
        .filter(|(u, _)| !quarantined.contains_key(u))
        .filter(|(u, _)| !external || !is_loopback_relay(u))
        .map(|(_, p)| *p)
        .min()
}

/// 是否存在未隔离的非 loopback 自有候选（R269）。
fn has_unquarantined_non_loopback(configured: &[(RelayUrl, u8)], quarantined: &HashMap<RelayUrl, (Instant, Duration)>) -> bool {
    configured.iter().any(|(u, _)| !quarantined.contains_key(u) && !is_loopback_relay(u))
}

/// 中继地址是否是本机回环（R269）：统一走 `nexus_fabric::relay_url_is_loopback`。
fn is_loopback_relay(url: &RelayUrl) -> bool {
    nexus_fabric::relay_url_is_loopback(url.as_str())
}

/// 优先作为 home 的中继（R182、R191、R269）：只取未被隔离候选中优先级数值最小的那一档，
/// 按配置顺序去重；同档多个交给 vendor 在档内按测得的延迟选。最优档全部被隔离时
/// 自动落到下一档；全部被隔离或没有候选时为空（回退到全部中继，含公共中继）。
///
/// R269：loopback 候选（localhost / 127.0.0.0/8 / ::1）不作为 R191 的普通档位参与延迟竞争——
/// 只要存在未隔离的非 loopback 候选，就把 loopback 排除出优先集（即使它的优先级数值更小或同为 0）。
/// 这样在 `--anchor-dev`（localhost，0 档）与 signal 等中继并存时，home 只在非 loopback 中选。
/// 只有当没有可用非 loopback 候选（完全没有，或全部被隔离）时，loopback 才按最后手段保留可用；
/// 它只对本机开发/测试有意义，外部设备无法经回环地址到达本机，`relay ls` / `doctor` 会明示。
pub(crate) fn preferred_relays(configured: &[(RelayUrl, u8)], quarantined: &HashMap<RelayUrl, (Instant, Duration)>) -> Vec<RelayUrl> {
    let Some(tier) = preferred_priority(configured, quarantined) else {
        return Vec::new();
    };
    let external = has_unquarantined_non_loopback(configured, quarantined);
    let mut out: Vec<RelayUrl> = Vec::new();
    for (url, priority) in configured {
        if *priority == tier
            && !quarantined.contains_key(url)
            && (!external || !is_loopback_relay(url))
            && !out.contains(url)
        {
            out.push(url.clone());
        }
    }
    out
}

/// 使用自有中继的 R191 优先档（R269）；仅剩回环自有中继时仍保留回环自有档，
/// 公共后备不抢自有候选——只有自有候选为空或全部被隔离（优先集为空）时，
/// 才由 vendor R182「优先集合为空回退全集」语义让公共后备接管。
fn preferred_home(
    configured: &[(RelayUrl, u8)], _fallback: &[RelayUrl], quarantined: &HashMap<RelayUrl, (Instant, Duration)>,
) -> (Vec<RelayUrl>, Option<u8>) {
    (preferred_relays(configured, quarantined), preferred_priority(configured, quarantined))
}

/// 是否把一条中继隔离（R254）：经出站代理时，已连接的 home relay
/// 不因应用层 ping 单独失败被隔离。ping 每次新建 CONNECT+TLS，
/// 代理慢时 ping 失败与已建立的中继连接是否在转发无关；拿它推翻
/// connected 状态会亲手制造 home 横跳（htch-m33 孤岛形态）。
/// 直连时 ping 失败仍是可信的黑洞信号（R127：TCP 不断、数据不通，
/// 10 秒内故障切换），已连接也照常隔离。
pub(crate) fn should_quarantine(connected: bool, proxied: bool, ping_dead: bool, has_error: bool, flap_dead: bool, failing_for: Duration, alternatives: usize) -> bool {
    if connected && proxied {
        return false;
    }
    if connected && !ping_dead {
        return false;
    }
    (ping_dead || has_error || flap_dead) && failing_for >= RELAY_FAIL_GRACE && alternatives > 0
}

/// flap 累计是否仍在窗口内（R254）。
fn flap_active(h: &RelayHealth, url: &RelayUrl, proxied: bool, now: Instant) -> bool {
    proxied && h.flap.get(url).is_some_and(|(since, _)| now.duration_since(*since) <= RELAY_FLAP_WINDOW)
}

/// 经代理 flap 判定：窗口内不稳定断开至少 2 次且距首次满 grace（R254）。
/// 单次瞬时断开不算；重连后稳定满阈值会清掉累计（on_connected_tick）。
fn flap_dead(h: &RelayHealth, url: &RelayUrl, proxied: bool, now: Instant) -> bool {
    flap_active(h, url, proxied, now)
        && h.flap.get(url).is_some_and(|(since, count)| *count >= 2 && now.duration_since(*since) >= RELAY_FAIL_GRACE)
}

/// monitor 每 tick 见到未 connected 的 home 时更新累计（R254）：
/// 若上一段 connected 未满稳定阈值就断开，记一次不稳定断开并保留
/// failing 计时（Connecting 的 last_error 为空也不能清，见调用点）。
/// status 消失（home 被主动降级/移出 home 集合）不是断开，不计 flap
/// 并清累计，避免降级被误判成 flap 隔离。
fn on_disconnected_tick(h: &mut RelayHealth, url: &RelayUrl, status_present: bool, proxied: bool, now: Instant) {
    let connected_since = h.connected_since.remove(url);
    if !status_present {
        h.flap.remove(url);
        h.failing_since.remove(url);
        return;
    }
    let Some(since) = connected_since else { return };
    // failing 计时只计断开后的时长：connected 期间不累计，否则单次
    // 断开会凭 connected 前的旧计时绕过 grace 立即隔离。flap 时长
    // 单独记在 flap 里（evaluate_relay 用 flap 首次时刻判定）。
    h.failing_since.remove(url);
    if proxied && now.duration_since(since) < RELAY_CONNECTED_STABLE {
        // 窗口外的旧累计先过期，再从本次重新计。
        if h.flap.get(url).is_some_and(|(first, _)| now.duration_since(*first) > RELAY_FLAP_WINDOW) {
            h.flap.remove(url);
        }
        let entry = h.flap.entry(url.clone()).or_insert((now, 0));
        entry.1 += 1;
    }
}

/// 清掉已不在候选集里的中继的健康累计（R254）：候选被配置移除后
/// connected/flap/failing/ping 残留会在它日后重新加入时误伤。
fn prune_health(h: &mut RelayHealth) {
    let candidates: HashSet<RelayUrl> = h.candidates().into_iter().collect();
    h.connected_since.retain(|u, _| candidates.contains(u));
    h.flap.retain(|u, _| candidates.contains(u));
    h.failing_since.retain(|u, _| candidates.contains(u));
    h.ping_failures.retain(|u, _| candidates.contains(u));
}

/// monitor 对一条候选的单 tick 隔离判定（R254，抽出以便测 tick 序列）：
/// status 为 None 表示不在 home 集合（peer home/已降级），
/// Some((connected, has_error)) 为 home 状态。返回 Some(原因) 表示隔离。
fn evaluate_relay(h: &mut RelayHealth, url: &RelayUrl, status: Option<(bool, bool)>, proxied: bool, now: Instant, alternatives: usize) -> Option<&'static str> {
    let (connected, has_error) = status.unwrap_or((false, false));
    if connected {
        if on_connected_tick(h, url, proxied, now) {
            return None;
        }
    } else {
        on_disconnected_tick(h, url, status.is_some(), proxied, now);
    }
    let ping_dead = h.ping_failures.get(url).copied().unwrap_or(0) >= RELAY_PING_FAILURES;
    let flap = flap_dead(h, url, proxied, now);
    if !ping_dead && !flap && !has_error {
        // R254：flap 窗口内不许 Connecting 态清 failing 计时，否则
        // 连上→断开→重连的 established flap 永远不隔离；窗口过期则清。
        if flap_active(h, url, proxied, now) {
            // 保留计时
        } else {
            h.flap.remove(url);
            h.failing_since.remove(url);
        }
        return None;
    }
    let since = if ping_dead {
        now - RELAY_FAIL_GRACE
    } else if flap {
        h.flap.get(url).map(|(first, _)| *first).unwrap_or(now)
    } else {
        *h.failing_since.entry(url.clone()).or_insert(now)
    };
    if should_quarantine(connected, proxied, ping_dead, has_error, flap, now.duration_since(since), alternatives) {
        Some(if ping_dead { "ping" } else if flap { "flap" } else { "error" })
    } else {
        None
    }
}

/// monitor 每 tick 见到 connected 的 home 时更新健康累计（R254）。
/// 返回 true 表示本 tick 豁免隔离判定（经代理已连接）；直连返回 false，
/// 走原判定（ping 黑洞信号照常隔离，R127）。
/// 经代理时清 ping 累计（断开后旧计数不立刻触发隔离）；failing 计时
/// 只在 connected 稳定满 RELAY_CONNECTED_STABLE 后才清——flap 时保留
/// 计时使断开后及时隔离，长期稳定后清掉免得陈旧计时误伤瞬时断开。
fn on_connected_tick(h: &mut RelayHealth, url: &RelayUrl, proxied: bool, now: Instant) -> bool {
    let since = *h.connected_since.entry(url.clone()).or_insert(now);
    if !proxied {
        return false;
    }
    h.ping_failures.remove(url);
    if now.duration_since(since) >= RELAY_CONNECTED_STABLE {
        h.failing_since.remove(url);
        h.flap.remove(url);
    }
    true
}

/// 后台检查中继健康，直到端点关闭。
pub(crate) async fn monitor_relays(ep: Endpoint, health: Arc<Mutex<RelayHealth>>, proxy: Option<ProxyEndpoint>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut ping_due = Instant::now();
    let mut applied_assist: Option<(Option<RelayUrl>, Option<RelayUrl>, Vec<RelayUrl>)> = None;
    // 任一变化都记 diag 说明选择理由（R191）。
    let mut applied_preferred: Option<PreferredSelection> = None;
    loop {
        tokio::select! {
            _ = ep.closed() => return,
            _ = tick.tick() => {}
        }
        // R182、R191：网络自有的中继（启动参数、锚点、中继池）中，未被移出的最低优先级
        // 数值档优先作为 home，同档按延迟选；公共中继只作后备。
        let (preferred, tier, candidates, fallback) = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            let (preferred, tier) = preferred_home(&h.configured, &h.fallback, &h.quarantined);
            (
                preferred,
                tier,
                h.configured.iter().map(|(u, p)| (u.clone(), *p, h.quarantined.contains_key(u))).collect(),
                h.fallback.iter().map(|u| (u.clone(), h.quarantined.contains_key(u))).collect(),
            )
        };
        let selection = (preferred, tier, candidates, fallback);
        if applied_preferred.as_ref() != Some(&selection) {
            let (preferred, tier, candidates, fallback) = &selection;
            let only_loopback = !preferred.is_empty() && preferred.iter().all(is_loopback_relay);
            let has_non_loopback_configured = candidates.iter().any(|(u, _, _)| !is_loopback_relay(u));
            let reason = if only_loopback {
                if has_non_loopback_configured {
                    format!(
                        "非 loopback 自有中继全部被隔离，退回 loopback 中继作最后手段（档 {}）；外部设备无法经此回环地址到达本机，仅本机开发/测试可用",
                        tier.map_or("-".to_string(), |t| t.to_string())
                    )
                } else {
                    format!(
                        "只有 loopback 中继候选（档 {}）；外部设备无法经此回环地址到达本机，仅本机开发/测试可用",
                        tier.map_or("-".to_string(), |t| t.to_string())
                    )
                }
            } else {
                match tier {
                    Some(tier) => format!("未被隔离的候选中最低优先级档 {tier}，同档按测得延迟选 home"),
                    None if candidates.is_empty() => "没有配置自有中继候选，照原样在全部中继里选 home".to_string(),
                    None => "自有中继候选全部被隔离，回退到全部中继（含公共中继）选 home".to_string(),
                }
            };
            nexus_fabric::diag::emit(
                "relay.preferred",
                nexus_fabric::diag::json!({
                    "relays": preferred.iter().map(|u| u.to_string()).collect::<Vec<_>>(),
                    "priority": tier,
                    "candidates": candidates.iter().map(|(u, p, quarantined)| nexus_fabric::diag::json!({ "url": u.to_string(), "priority": p, "quarantined": quarantined, "loopback": is_loopback_relay(u) })).collect::<Vec<_>>(),
                    "fallback_candidates": fallback.iter().map(|(u, quarantined)| nexus_fabric::diag::json!({ "url": u.to_string(), "quarantined": quarantined, "loopback": is_loopback_relay(u) })).collect::<Vec<_>>(),
                    "reason": reason,
                }),
            );
            if applied_preferred.as_ref().map(|(relays, _, _, _)| relays) != Some(preferred) {
                iroh::nexus_set_preferred_relays(preferred.clone());
            }
            applied_preferred = Some(selection);
        }
        // R288：所有池内候选都保持连接；连接状态来自共享池 watcher（附带 home 兼容状态）。
        let home_statuses = ep.home_relay_status().get();
        let mut statuses = ep.nexus_relay_pool_status().get();
        for s in &home_statuses {
            if !statuses.iter().any(|x| x.url() == s.url()) {
                statuses.push(s.clone());
            }
        }
        // R288：在 vendor 层 pin 住全部活跃候选（隔离中的除外），不依赖单一 home。
        let desired_pin: Vec<RelayUrl> = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.configured
                .iter()
                .map(|(u, _)| u.clone())
                .chain(h.fallback.iter().cloned())
                .filter(|u| !h.quarantined.contains_key(u))
                .collect()
        };
        let pin_changed = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.pool_pinned != desired_pin
        };
        if pin_changed {
            ep.nexus_set_pool_relays(desired_pin.clone()).await;
            health.lock().unwrap_or_else(|e| e.into_inner()).pool_pinned = desired_pin.clone();
        }
        // Home is where peers are told to find us, not necessarily where a
        // live connection sends. Track the actual selected relay on each active
        // connection, even if we never observed it as our own home.
        let mut monitored: HashSet<RelayUrl> = desired_pin.iter().cloned().collect();
        for s in &statuses {
            if health.lock().unwrap_or_else(|e| e.into_inner()).is_candidate(s.url()) {
                monitored.insert(s.url().clone());
            }
        }
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.connections.retain(|_, weak| {
                let Some(conn) = weak.upgrade() else { return false };
                if conn.close_reason().is_some() {
                    return false;
                }
                for path in conn.paths().iter().filter(|p| p.is_selected()) {
                    if let iroh::TransportAddr::Relay(url) = path.remote_addr() {
                        monitored.insert(url.clone());
                    }
                }
                true
            });
            monitored.retain(|url| h.is_candidate(url) && !h.quarantined.contains_key(url));
            prune_health(&mut h);
        }
        if let Some((Some(pinned), Some(_), _)) = applied_assist.as_ref() {
            monitored.insert(pinned.clone());
        }
        if ping_due.elapsed() >= ping_timeout(proxy.as_ref()).max(RELAY_PING_EVERY) {
            ping_due = Instant::now();
            let tls = ep.tls_config();
            // R288/R289：所有池内候选都独立探测；原 R254 对非 connected 候选跳过
            // 探测会让一直在握手的候选永远无法被发现不可用。
            let results = futures_util::future::join_all(monitored.iter().map(|url| {
                let proxy = proxy.clone();
                async move {
                    (url, crate::discovery::relay_ping(url.as_str(), tls, ping_timeout(proxy.as_ref()), proxy.as_ref()).await.is_ok())
                }
            })).await;
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            for (url, ok) in results {
                if ok {
                    h.ping_failures.remove(url);
                } else {
                    *h.ping_failures.entry(url.clone()).or_insert(0) += 1;
                }
            }
        }
        let now = Instant::now();
        let mut to_remove = Vec::new();
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            for url in monitored {
                if h.quarantined.contains_key(&url) {
                    continue;
                }
                let status = statuses.iter().find(|s| s.url() == &url);
                let alternatives = h.candidates().iter().filter(|u| **u != url && !h.quarantined.contains_key(*u)).count();
                let verdict = evaluate_relay(
                    &mut h,
                    &url,
                    status.map(|s| (s.is_connected(), s.last_error().is_some())),
                    proxy.is_some(),
                    now,
                    alternatives,
                );
                if let Some(reason) = verdict {
                    if !h.is_candidate(&url) {
                        continue;
                    }
                    let detail = match reason {
                        "ping" => Some("中继应用层探测连续失败（可能是网络黑洞）".to_string()),
                        "flap" => Some("home relay 反复断开重连（flap）".to_string()),
                        _ => status.and_then(|s| s.last_error()).map(|e| format!("{e:#}")),
                    };
                    h.failing_since.remove(&url);
                    h.ping_failures.remove(&url);
                    h.connected_since.remove(&url);
                    h.flap.remove(&url);
                    h.quarantined.insert(url.clone(), (now + Duration::from_secs(1), Duration::from_secs(1)));
                    h.inserted.retain(|u| u != &url);
                    h.events.push(health_event("relay.candidate.unhealthy", &url, "failed", detail));
                    to_remove.push(url);
                }
            }
        }
        for url in to_remove {
            ep.remove_relay(&url).await;
        }
        let assist = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            let mut failed: Vec<_> = h.quarantined.keys().cloned().collect();
            failed.sort();
            // configured 已按优先档顺序排列（启动参数/锚点在前、池内按优先级），
            // 第一个符合条件的即当前最优先的可用候选（R191）。
            let standby = if !failed.is_empty() {
                // Both endpoints know the pool; after a failure probe the first
                // allowed alternate on the same QUIC connection.
                h.candidates().iter().find(|u| !h.quarantined.contains_key(*u)).cloned()
            } else if h.hot_standby {
                h.candidates().iter().find(|u| !home_statuses.iter().any(|s| s.url() == *u)).cloned()
            } else {
                None
            };
            // The already-registered home may be an alternate for a specific
            // established connection: it need not match that connection's
            // incumbent. Probe it in addition to the pinned alternate.
            let hot_home = if h.hot_standby && failed.is_empty() && h.candidates().len() > 1 {
                home_statuses.iter().find(|s| s.is_connected() && h.is_candidate(s.url())).map(|s| s.url().clone())
            } else {
                None
            };
            (standby, hot_home, failed)
        };
        if applied_assist.as_ref() != Some(&assist) {
            ep.nexus_relay_continuity(assist.0.clone(), assist.1.clone(), assist.2.clone()).await;
            applied_assist = Some(assist);
        }
        let due: Vec<RelayUrl> = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.quarantined.iter().filter(|(_, (next, _))| *next <= now).map(|(u, _)| u.clone()).collect()
        };
        // 恢复探测并行跑：经代理每条最长两个预算周期，串行会把 monitor
        // 循环拖住一分钟量级，期间优先档选择与隔离判定都不更新。
        let recovery = futures_util::future::join_all(due.into_iter().map(|url| {
            let proxy = proxy.clone();
            let tls = ep.tls_config();
            async move {
                let alive = tcp_alive(&url, proxy.as_ref()).await && crate::discovery::relay_ping(url.as_str(), tls, ping_timeout(proxy.as_ref()), proxy.as_ref()).await.is_ok();
                (url, alive)
            }
        }))
        .await;
        for (url, alive) in recovery {
            let still_configured = {
                let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
                let configured = h.is_candidate(&url);
                if alive || !configured {
                    h.quarantined.remove(&url);
                    if configured {
                        if !h.inserted.contains(&url) {
                            h.inserted.push(url.clone());
                        }
                        h.events.push(health_event("relay.candidate.recovered", &url, "recovered", None));
                    }
                } else if let Some((next, backoff)) = h.quarantined.get_mut(&url) {
                    *backoff = (*backoff * 2).min(RELAY_BACKOFF_MAX);
                    *next = Instant::now() + *backoff;
                }
                configured
            };
            if alive && still_configured {
                // 公共后备恢复时放回它原有的配置（含 QUIC 探测），不要降级成无探测配置。
                let config = iroh::defaults::prod::default_relay_map()
                    .get(&url)
                    .map(|c| (*c).clone())
                    .unwrap_or_else(|| iroh::RelayConfig::new(url.clone(), None));
                ep.insert_relay(url.clone(), Arc::new(config)).await;
            }
        }
    }
}

#[cfg(test)]
mod preferred_tests {
    use super::*;

    // covers: R182
    #[test]
    fn own_relays_that_are_not_quarantined_are_preferred_as_home() {
        let a: RelayUrl = "http://124.221.50.187:3343".parse().unwrap();
        let b: RelayUrl = "https://signal.example".parse().unwrap();
        // 同档（同为优先级 0）时与 R182 一致：没被移出的自有中继全部优先。
        let configured = [(a.clone(), 0), (b.clone(), 0)];
        let mut q = HashMap::new();
        assert_eq!(preferred_relays(&configured, &q), vec![a.clone(), b.clone()]);
        q.insert(a.clone(), (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_relays(&configured, &q), vec![b.clone()], "a failing own relay is not preferred");
        q.insert(b.clone(), (Instant::now(), Duration::from_secs(1)));
        assert!(preferred_relays(&configured, &q).is_empty(), "all own relays down: fall back to every relay (public included)");
        assert!(preferred_relays(&[], &HashMap::new()).is_empty(), "no own relays: unchanged behaviour");
    }

    // covers: R254
    #[test]
    fn connected_home_is_never_quarantined_by_ping_alone() {
        let grace = RELAY_FAIL_GRACE;
        // 经代理已连接：ping 连续失败、甚至同时有历史错误，都不隔离
        // （ping 新建 CONNECT 失败与已建立连接是否转发无关）。
        assert!(!should_quarantine(true, true, true, false, false, grace * 10, 2));
        assert!(!should_quarantine(true, true, true, true, false, grace * 10, 2));
        assert!(!should_quarantine(true, true, false, true, false, grace * 10, 2));
        // 直连已连接 + ping 判定死亡 = 黑洞信号，照常隔离（R127）。
        assert!(should_quarantine(true, false, true, false, false, grace, 1));
        // 直连已连接但 ping 没死：历史错误不隔离。
        assert!(!should_quarantine(true, false, false, true, false, grace * 10, 2));
        // 未连接：ping 判定死亡或连接报错，满 grace 且有备选才隔离。
        assert!(should_quarantine(false, true, true, false, false, grace, 1));
        assert!(should_quarantine(false, false, false, true, false, grace, 1));
        // 未满 grace、无备选、或无失败信号：不隔离。
        assert!(!should_quarantine(false, false, true, false, false, grace / 2, 1));
        assert!(!should_quarantine(false, false, true, false, false, grace, 0));
        assert!(!should_quarantine(false, false, false, false, false, grace * 10, 2));
    }

    // covers: R254
    #[test]
    fn connected_tick_clears_ping_and_stale_failing_only_when_stable() {
        let url: RelayUrl = "https://signal.example".parse().unwrap();
        let t0 = Instant::now();
        let mut h = RelayHealth::default();
        h.ping_failures.insert(url.clone(), 5);
        h.failing_since.insert(url.clone(), t0 - Duration::from_secs(60));
        // 经代理刚连上：豁免、清 ping 累计，但 failing 计时保留（flap 防护）。
        assert!(on_connected_tick(&mut h, &url, true, t0));
        assert!(!h.ping_failures.contains_key(&url));
        assert!(h.failing_since.contains_key(&url), "flap window keeps failing timer");
        // 稳定未满阈值：仍保留。
        assert!(on_connected_tick(&mut h, &url, true, t0 + RELAY_CONNECTED_STABLE - Duration::from_millis(1)));
        assert!(h.failing_since.contains_key(&url));
        // 稳定满阈值：清陈旧 failing 计时，瞬时断开不立刻隔离。
        assert!(on_connected_tick(&mut h, &url, true, t0 + RELAY_CONNECTED_STABLE));
        assert!(!h.failing_since.contains_key(&url), "stable connection clears stale failing timer");
        // 直连不豁免（R127 黑洞判定照常走），也不清 ping 累计。
        let mut h2 = RelayHealth::default();
        h2.ping_failures.insert(url.clone(), 2);
        assert!(!on_connected_tick(&mut h2, &url, false, t0));
        assert_eq!(h2.ping_failures.get(&url), Some(&2));
    }

    // covers: R254
    #[test]
    fn established_flap_eventually_quarantines_when_proxied() {
        let url: RelayUrl = "https://signal.example".parse().unwrap();
        let t0 = Instant::now();
        let mut h = RelayHealth::default();
        // 第一段 connected 1 秒就断：记 1 次不稳定断开，还不隔离。
        assert!(on_connected_tick(&mut h, &url, true, t0));
        on_disconnected_tick(&mut h, &url, true, true, t0 + Duration::from_secs(1));
        assert!(!flap_dead(&h, &url, true, t0 + Duration::from_secs(3)));
        assert!(h.flap.contains_key(&url), "flap timer kept across connecting");
        // 重连 1 秒又断：2 次不稳定断开，距首次满 grace 后判定 flap 死亡。
        assert!(on_connected_tick(&mut h, &url, true, t0 + Duration::from_secs(2)));
        on_disconnected_tick(&mut h, &url, true, true, t0 + Duration::from_secs(3));
        assert!(flap_dead(&h, &url, true, t0 + Duration::from_secs(3)));
        assert!(should_quarantine(false, true, false, false, true, RELAY_FAIL_GRACE, 1));
        // 直连不走 flap 判定（ping 黑洞信号覆盖）。
        assert!(!flap_dead(&h, &url, false, t0 + Duration::from_secs(3)));
        // 重连并稳定满阈值：flap 累计与 failing 计时全清。
        assert!(on_connected_tick(&mut h, &url, true, t0 + Duration::from_secs(4)));
        assert!(on_connected_tick(&mut h, &url, true, t0 + Duration::from_secs(4) + RELAY_CONNECTED_STABLE));
        assert!(!h.flap.contains_key(&url));
        assert!(!h.failing_since.contains_key(&url));
        // 稳定连接后断开不记 flap。
        on_disconnected_tick(&mut h, &url, true, true, t0 + Duration::from_secs(20));
        assert!(!h.flap.contains_key(&url));
    }

    // covers: R254
    #[test]
    fn evaluate_relay_tick_sequences_flap_demotion_and_expiry() {
        let url: RelayUrl = "https://signal.example".parse().unwrap();
        let t0 = Instant::now();
        let sec = Duration::from_secs;
        // established flap 全序列（含 Connecting tick）：最终隔离。
        let mut h = RelayHealth::default();
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(1), 1), None);
        // Connecting（无 error）不清 flap 计时。
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, false)), true, t0 + sec(1), 1), None);
        assert!(h.flap.contains_key(&url));
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0 + sec(2), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(3), 1), Some("flap"));
        // 主动降级（status 消失）不计 flap、不隔离，累计清掉。
        let mut h = RelayHealth::default();
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, None, true, t0 + sec(1), 1), None);
        assert!(!h.flap.contains_key(&url));
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0 + sec(2), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, None, true, t0 + sec(3), 1), None);
        // 窗口外第二次不稳定断开重新计数，不误隔离。
        let mut h = RelayHealth::default();
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(1), 1), None);
        let t1 = t0 + RELAY_FLAP_WINDOW + sec(10);
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t1, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t1 + sec(1), 1), None);
        assert_eq!(h.flap.get(&url).map(|(_, c)| *c), Some(1));
        // 单次瞬时断开后重连稳定：不隔离，累计清。
        let mut h = RelayHealth::default();
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(1), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0 + sec(2), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0 + sec(2) + RELAY_CONNECTED_STABLE, 1), None);
        assert!(!h.flap.contains_key(&url));
    }

    // covers: R254
    #[test]
    fn single_disconnect_after_unstable_connection_still_gets_grace() {
        let url: RelayUrl = "https://signal.example".parse().unwrap();
        let t0 = Instant::now();
        let sec = Duration::from_secs;
        let mut h = RelayHealth::default();
        // 断开报错攒 failing 计时 → 重连（未稳定）→ 再断开：
        // failing 不含 connected 时长，断开当 tick 不隔离，满 grace 才隔离。
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0, 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((true, false)), true, t0 + sec(1), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(5), 1), None);
        assert_eq!(evaluate_relay(&mut h, &url, Some((false, true)), true, t0 + sec(5) + RELAY_FAIL_GRACE, 1), Some("error"));
        // 候选移除后累计全清，重新加入不带残留。
        let mut h = RelayHealth::default();
        h.connected_since.insert(url.clone(), t0);
        h.flap.insert(url.clone(), (t0, 2));
        h.failing_since.insert(url.clone(), t0);
        h.ping_failures.insert(url.clone(), 2);
        prune_health(&mut h);
        assert!(h.connected_since.is_empty() && h.flap.is_empty() && h.failing_since.is_empty() && h.ping_failures.is_empty());
    }

    // covers: R191
    #[test]
    fn cli_priority_zero_beats_config_priority_100() {
        // 实测形态：启动参数 signal（优先级 0）与连接配置下发的腾讯中继（优先级 100）
        // 同属自有集合时，优先集合只含 signal，延迟更低的备份不能抢 home。
        let signal: RelayUrl = "https://signal.example".parse().unwrap();
        let backup: RelayUrl = "http://124.221.50.187:3343".parse().unwrap();
        let configured = [(signal.clone(), 0), (backup.clone(), 100)];
        let q = HashMap::new();
        assert_eq!(preferred_priority(&configured, &q), Some(0));
        assert_eq!(preferred_relays(&configured, &q), vec![signal.clone()]);
        // 两者都测到了延迟时，vendor 只允许优先档的 signal 当 home。
        let measured = [signal.clone(), backup.clone()];
        let preferred = preferred_relays(&configured, &q);
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &signal));
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &backup), "priority 100 backup must not win on latency");
        // signal 还没测到延迟时备份可暂当 home，故障转移不等待隔离。
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&backup), &preferred, &backup));
    }

    // covers: R191
    #[test]
    fn quarantined_best_tier_fails_over_to_next_tier() {
        let a: RelayUrl = "https://a.example".parse().unwrap();
        let b: RelayUrl = "https://b.example".parse().unwrap();
        let c: RelayUrl = "https://c.example".parse().unwrap();
        let configured = [(a.clone(), 0), (b.clone(), 10), (c.clone(), 100)];
        let mut q = HashMap::new();
        q.insert(a.clone(), (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_priority(&configured, &q), Some(10));
        assert_eq!(preferred_relays(&configured, &q), vec![b.clone()], "best tier quarantined: next tier takes over");
        q.insert(b.clone(), (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_relays(&configured, &q), vec![c.clone()]);
        q.insert(c, (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_priority(&configured, &q), None);
        assert!(preferred_relays(&configured, &q).is_empty(), "all quarantined: fall back to every relay (public included)");
    }

    // covers: R269
    #[test]
    fn loopback_is_excluded_from_preferred_home_when_a_non_loopback_candidate_exists() {
        let localhost: RelayUrl = "http://localhost:3340".parse().unwrap();
        let loopback_v4: RelayUrl = "http://127.0.0.1:3341".parse().unwrap();
        let signal: RelayUrl = "https://signal.example".parse().unwrap();
        // 实测形态：--anchor-dev 的 localhost（0 档）、cli 回环（0 档）与 signal（0 档）同档。
        let configured = [(localhost.clone(), 0), (loopback_v4.clone(), 0), (signal.clone(), 0)];
        let q = HashMap::new();
        assert_eq!(preferred_priority(&configured, &q), Some(0));
        assert_eq!(preferred_relays(&configured, &q), vec![signal.clone()], "localhost must not compete on latency");
        let measured = [localhost.clone(), loopback_v4.clone(), signal.clone()];
        let preferred = preferred_relays(&configured, &q);
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &signal));
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &localhost), "loopback must not win home by low latency");
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &loopback_v4));
        // 不是把 loopback 降到某个更低数值档：非 loopback 即使优先级数值更大也仍然胜过 loopback。
        let configured = [(localhost.clone(), 0), (signal.clone(), 100)];
        assert_eq!(preferred_priority(&configured, &q), Some(100));
        assert_eq!(preferred_relays(&configured, &q), vec![signal.clone()]);
    }

    // covers: R269
    #[test]
    fn loopback_only_candidates_remain_usable_and_non_loopback_quarantine_allows_last_resort() {
        let localhost: RelayUrl = "http://localhost:3340".parse().unwrap();
        let signal: RelayUrl = "https://signal.example".parse().unwrap();
        // 只有 loopback：保留可用（本机开发/测试）。
        let only = [(localhost.clone(), 0)];
        let q = HashMap::new();
        assert_eq!(preferred_priority(&only, &q), Some(0));
        assert_eq!(preferred_relays(&only, &q), vec![localhost.clone()]);
        // 非 loopback 候选全部被隔离：loopback 作为最后手段（可由展示层明示状态）。
        let mixed = [(localhost.clone(), 0), (signal.clone(), 0)];
        let mut q = HashMap::new();
        q.insert(signal.clone(), (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_relays(&mixed, &q), vec![localhost]);
    }

    // covers: R269
    #[test]
    fn public_fallback_precedes_loopback_only_own_tier() {
        let local: RelayUrl = "http://localhost:3340".parse().unwrap();
        let signal: RelayUrl = "https://signal.example".parse().unwrap();
        let public: RelayUrl = "https://use1-1.relay.iroh.network".parse().unwrap();
        let only = [(local.clone(), 0)];
        let mixed = [(local.clone(), 0), (signal.clone(), 100)];
        let fallback = [public.clone(), public.clone(), local.clone()];
        let mut q = HashMap::new();
        assert_eq!(preferred_home(&only, &[], &q), (vec![local.clone()], Some(0)));
        // 自有候选仅 loopback：公共后备只在自有候选为空/全隔离时接管；
        // 存在公共后备也不得抢走 loopback 自有档（R269 原 spec）。
        let (preferred, tier) = preferred_home(&only, &fallback, &q);
        assert_eq!(preferred, vec![local.clone()], "仅 loopback 自有候选时不得切到公共后备");
        assert_eq!(tier, Some(0));
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&local), &preferred, &local));
        assert!(iroh::nexus_home_allowed(&[local.clone(), public.clone()], &preferred, &local));
        assert!(!iroh::nexus_home_allowed(&[local.clone(), public.clone()], &preferred, &public));
        // 有非 loopback 自有候选时按 R191 档位选，公共后备同样不抢。
        assert_eq!(preferred_home(&mixed, &fallback, &q), (vec![signal.clone()], Some(100)));
        // 非 loopback 自有候选被隔离：回落到 loopback 自有档，不优先公共后备。
        q.insert(signal, (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_home(&mixed, &fallback, &q), (vec![local.clone()], Some(0)));
        // 自有候选全部被隔离（优先集为空）后才由 vendor R182 回退全集，公共后备接管。
        q.insert(local.clone(), (Instant::now(), Duration::from_secs(1)));
        let (preferred, tier) = preferred_home(&mixed, &fallback, &q);
        assert_eq!(preferred, Vec::new(), "自有候选全部隔离时优先集为空，交给原有公共回退");
        assert_eq!(tier, None);
        assert!(!iroh::nexus_home_allowed(&[local.clone(), public.clone()], &preferred, &local));
        assert!(iroh::nexus_home_allowed(&[local.clone(), public.clone()], &preferred, &public));
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&public), &preferred, &public));
    }

    // covers: R269
    #[test]
    fn loopback_host_detection_matches_localhost_and_loopback_ips_only() {
        for u in [
            "http://localhost:3340",
            "http://LOCALHOST:3340",
            "http://127.0.0.1:3341",
            "http://127.0.0.2:3343",
            "https://[::1]:3443/",
            "http://localhost",
            // IPv4-mapped IPv6 必须按映射后的 IPv4 判定（CRITICAL-1）。
            "http://[::ffff:127.0.0.1]:3340",
            "http://[::ffff:7f00:1]:3340",
            // unspecified 监听地址对外部 peer 同样不可达，与 loopback 同等排除（SUGGESTION-1）。
            "http://0.0.0.0:3340",
            "https://[::]:3443/",
            "http://[::ffff:0.0.0.0]:3340",
        ] {
            assert!(nexus_fabric::relay_url_is_loopback(u), "{u} 应判定为 loopback/本机不可达");
        }
        for u in [
            "https://signal.example",
            "http://10.144.144.100:3340",
            "http://192.168.1.1:3340",
            "http://[2001:db8::1]:3340/",
            "http://localhost.evil.com:3340",
            "https://127.example",
            "http://[::ffff:10.0.0.1]:3340",
            "http://[::ffff:a00:1]:3340",
        ] {
            assert!(!nexus_fabric::relay_url_is_loopback(u), "{u} 不应判定为 loopback");
        }
        // 未加方括号的 IPv6 literal 不是合法 URL authority：RelayUrl 上游解析即拒绝，
        // 因此不会进入候选集；这里锁定该事实，不给非法输入加解析分支。
        for invalid in ["http://::1", "http://::1:3341", "http://[::1:3341"] {
            assert!(invalid.parse::<RelayUrl>().is_err(), "{invalid} 不应被 RelayUrl 接受");
        }
    }

    // covers: R269
    #[test]
    fn vendor_home_fallback_never_selects_local_only_addresses() {
        let localhost: RelayUrl = "http://localhost:3340".parse().unwrap();
        let signal: RelayUrl = "https://signal.example".parse().unwrap();
        let public: RelayUrl = "https://euc1-1.relay.n0.iroh.link".parse().unwrap();
        let measured = [localhost.clone(), signal.clone(), public.clone()];
        // CRITICAL-2：preferred 为空（回退全集/公共中继）且 measured 混合时，loopback/unspecified 不可作 home。
        assert!(!iroh::nexus_home_allowed(&measured, &[], &localhost), "empty preferred must reject loopback");
        let unspecified: RelayUrl = "http://0.0.0.0:3340".parse().unwrap();
        assert!(!iroh::nexus_home_allowed(&measured, &[], &unspecified), "empty preferred must reject unspecified");
        assert!(iroh::nexus_home_allowed(&measured, &[], &public), "empty preferred still allows public relays");
        // preferred 含本机（最后手段）时允许；preferred 只有非本机且 measured 混合时 loopback 不允许。
        assert!(iroh::nexus_home_allowed(&measured, std::slice::from_ref(&localhost), &localhost));
        assert!(!iroh::nexus_home_allowed(&measured, std::slice::from_ref(&signal), &localhost));
        // preferred 里非本机候选尚未测到延迟（measured 仅 loopback）时临时允许 loopback；
        // signal 测到后 measured 变混合，下一轮 report 即拒绝并切走（多 endpoint 时序语义）。
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&localhost), std::slice::from_ref(&signal), &localhost));
        // CRITICAL-3：loopback 被 quarantine 后，优先集合排除它（仅 loopback 时为空、混合时只剩
        // 非 loopback）；vendor 对混合 measured 不允许它作 home，而仅本机 loopback 实测按 (d)
        // 保留可用。retain 同时停止对已隔离候选的常规 ping，恢复探测走独立的有界退避路径。
        let mut q = HashMap::new();
        q.insert(localhost.clone(), (Instant::now(), Duration::from_secs(1)));
        let only_loopback = [(localhost.clone(), 0)];
        let empty = preferred_relays(&only_loopback, &q);
        assert!(empty.is_empty());
        // (d) preferred 为空但本 endpoint 实测仅 loopback：仍允许（仅本机/全局 preferred 为空）。
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&localhost), &empty, &localhost));
        let mixed = [(localhost.clone(), 0), (signal.clone(), 0)];
        let preferred = preferred_relays(&mixed, &q);
        assert_eq!(preferred, vec![signal.clone()]);
        let measured = [localhost.clone(), signal.clone()];
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &localhost));
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &signal));
        // 双侧判定函数锁定同一组输入（vendor 与 nexus-fabric 语义一致）。
        for u in [
            "http://localhost:3340",
            "http://LOCALHOST:3340",
            "http://127.0.0.1:3341",
            "http://127.0.0.2:3343",
            "https://[::1]:3443/",
            "http://localhost",
            "http://[::ffff:127.0.0.1]:3340",
            "http://[::ffff:7f00:1]:3340",
            "http://0.0.0.0:3340",
            "https://[::]:3443/",
            "http://[::ffff:0.0.0.0]:3340",
            "https://signal.example",
            "http://10.144.144.100:3340",
            "http://192.168.1.1:3340",
            "http://[2001:db8::1]:3340/",
            "http://localhost.evil.com:3340",
            "https://127.example",
            "http://[::ffff:10.0.0.1]:3340",
            "http://[::ffff:a00:1]:3340",
        ] {
            let parsed: RelayUrl = u.parse().unwrap();
            assert_eq!(
                nexus_fabric::relay_url_is_loopback(u),
                iroh::nexus_relay_url_is_local_only(&parsed),
                "{u} 两侧判定必须一致"
            );
        }
    }

    // covers: R269
    #[test]
    fn vendor_home_allowed_multi_endpoint_loopback_semantics() {
        let own_a: RelayUrl = "http://127.0.0.1:41001".parse().unwrap();
        let own_b: RelayUrl = "http://localhost:41002".parse().unwrap();
        let other_loopback: RelayUrl = "http://127.0.0.1:42001".parse().unwrap();
        let localhost: RelayUrl = "http://localhost:3340".parse().unwrap();
        let unspecified: RelayUrl = "http://0.0.0.0:3340".parse().unwrap();
        let signal: RelayUrl = "https://signal.example".parse().unwrap();

        // (a) preferred 是同进程另一个 endpoint 的 loopback 端口，本 endpoint 实测只有自己的
        // 两个 loopback → 两者都允许（loopback 池内 failover 不受全局 preferred 覆写影响）。
        let measured = [own_a.clone(), own_b.clone()];
        let preferred = [other_loopback.clone()];
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &own_a));
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &own_b));
        // 不在本 endpoint 实测里的地址不因此放行。
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &localhost));

        // (b) measured 混合 signal + localhost、preferred=[signal] → localhost 拒绝（tencent 形态）。
        let mixed = [signal.clone(), localhost.clone()];
        assert!(!iroh::nexus_home_allowed(&mixed, std::slice::from_ref(&signal), &localhost));
        assert!(iroh::nexus_home_allowed(&mixed, std::slice::from_ref(&signal), &signal));
        let mixed_unspecified = [signal.clone(), unspecified.clone()];
        assert!(!iroh::nexus_home_allowed(&mixed_unspecified, std::slice::from_ref(&signal), &unspecified));

        // (c) preferred 显式含 localhost，即使 measured 混合 → 允许（原语义）。
        assert!(iroh::nexus_home_allowed(&mixed, std::slice::from_ref(&localhost), &localhost));

        // (d) preferred 空、measured 仅 loopback → 允许。
        assert!(iroh::nexus_home_allowed(&measured, &[], &own_a));
        assert!(iroh::nexus_home_allowed(&measured, &[], &own_b));

        // (e) preferred 空、measured 混合 → localhost 拒绝、signal 允许。
        assert!(!iroh::nexus_home_allowed(&mixed, &[], &localhost));
        assert!(iroh::nexus_home_allowed(&mixed, &[], &signal));

        // 时序：measured 仅 loopback 但 preferred=[signal]（signal 尚未测到）时临时允许；
        // signal 测到后测集变混合，下一轮 report 即拒绝 loopback 并切到 signal。
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&localhost), std::slice::from_ref(&signal), &localhost));
        assert!(!iroh::nexus_home_allowed(&mixed, std::slice::from_ref(&signal), &localhost));
    }

    // covers: R191
    #[test]
    fn dual_source_same_url_counts_once_at_best_tier() {
        // 同一地址既是启动参数/锚点（0）又在连接配置池（100）：优先集合只含一条、
        // 档位按 0 算；该地址被隔离后两条同时失效，优先集合为空回退全部中继。
        let u: RelayUrl = "https://signal.example".parse().unwrap();
        let configured = [(u.clone(), 0), (u.clone(), 100)];
        let mut q = HashMap::new();
        assert_eq!(preferred_priority(&configured, &q), Some(0));
        assert_eq!(preferred_relays(&configured, &q), vec![u.clone()]);
        q.insert(u, (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_priority(&configured, &q), None);
        assert!(preferred_relays(&configured, &q).is_empty(), "dual-source relay quarantined: fall back to every relay");
    }

    // covers: R191
    #[test]
    fn same_tier_relays_are_all_allowed_as_home() {
        let a: RelayUrl = "https://a.example".parse().unwrap();
        let b: RelayUrl = "https://b.example".parse().unwrap();
        let backup: RelayUrl = "https://backup.example".parse().unwrap();
        let configured = [(a.clone(), 10), (b.clone(), 10), (backup.clone(), 100)];
        let q = HashMap::new();
        let preferred = preferred_relays(&configured, &q);
        assert_eq!(preferred, vec![a.clone(), b.clone()], "same tier: all preferred, backup excluded");
        // 同档两者都允许当 home、备份档不允许。本用例只验全部允许；档内按测得
        // 延迟选是复用的 R182 vendor 机制，不在此验。
        let measured = [a.clone(), b.clone(), backup.clone()];
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &a));
        assert!(iroh::nexus_home_allowed(&measured, &preferred, &b));
        assert!(!iroh::nexus_home_allowed(&measured, &preferred, &backup));
        // 同档一个被隔离时另一个仍在优先档，不落到备份档。
        let mut q = HashMap::new();
        q.insert(a, (Instant::now(), Duration::from_secs(1)));
        assert_eq!(preferred_relays(&configured, &q), vec![b]);
    }

    // covers: R182
    #[test]
    fn home_selection_only_considers_measured_own_relays() {
        let public: RelayUrl = "https://euc1-1.relay.n0.iroh.link".parse().unwrap();
        let own: RelayUrl = "http://124.221.50.187:3343".parse().unwrap();
        let both = [public.clone(), own.clone()];
        let preferred = [own.clone()];
        assert!(iroh::nexus_home_allowed(&both, &preferred, &own));
        assert!(!iroh::nexus_home_allowed(&both, &preferred, &public), "public relay is only a fallback");
        assert!(iroh::nexus_home_allowed(std::slice::from_ref(&public), &preferred, &public), "own relay unmeasured: public allowed");
        assert!(iroh::nexus_home_allowed(&both, &[], &public), "no preference: original behaviour");
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    // covers: R266
    #[test]
    fn admission_exposes_serving_and_last_denied_reason() {
        let admission = Admission::default();
        assert!(!admission.serving());
        let id = crate::node_id_from_seed(&[9; 32]);
        assert!(admission.check(id.0).is_err(), "名册为空时任何端点都应被拒");
        let (denied, last) = admission.denials();
        assert_eq!(denied, 1);
        let last = last.expect("应记录最近一次拒绝");
        assert!(last.contains(&id.short()) && last.contains("不是本网络名册里的设备"), "{last}");
        admission.mark_serving();
        assert!(admission.serving());
        admission.clear_serving();
        assert!(!admission.serving());
    }


#[cfg(test)]
mod pool_selection_tests {
    use super::*;

    fn url(i: usize) -> RelayUrl {
        format!("https://relay-{i:02}.example").parse().unwrap()
    }

    // covers: R288 F288-1, F288-3
    #[test]
    fn pool_selection_is_deterministic_capped_and_reserves_public_fallback() {
        let config: Vec<(RelayUrl, u8)> = (0..20).map(|i| (url(i), (i % 5) as u8)).collect();
        let local: Vec<(RelayUrl, u8)> = (100..103).map(|i| (url(i), 0)).collect();
        let fallback: Vec<RelayUrl> = (200..204).map(url).collect();
        let (own, fb, over) = select_pool(&config, &local, &fallback);
        assert_eq!(own.len(), 12, "公共后备 4 条预留后，自有最多 12 条");
        assert_eq!(fb.len(), 4);
        assert_eq!(over.len(), (20 + 3) - 12, "超出上限的自有候选全部列出而非静默丢弃");
        assert!(over.iter().all(|c| c.over_limit && !c.fallback));
        assert!(own.iter().all(|(u, _)| config.iter().any(|(c, _)| c == u)), "配置候选优先于本地启动参数");
        // 同输入任意顺序得到同一确定性选择。
        let mut reversed = config.clone();
        reversed.reverse();
        let mut local_rev = local.clone();
        local_rev.reverse();
        let (own2, fb2, _) = select_pool(&reversed, &local_rev, &fallback);
        assert_eq!(own, own2);
        assert_eq!(fb, fb2);
        // 公共后备关闭（fallback 空）时 16 个名额全部给自有，集合仍确定。
        let (own, fb, over) = select_pool(&config, &local, &[]);
        assert_eq!(own.len(), 16);
        assert!(fb.is_empty());
        assert_eq!(over.len(), 20 + 3 - 16);
        // 去重：同一地址同时来自配置与本地只占一个名额。
        let dup = vec![(url(0), 0)];
        let (own, _, over) = select_pool(&dup, &dup, &[]);
        assert_eq!(own.len(), 1);
        assert!(over.is_empty());
    }
}
}
