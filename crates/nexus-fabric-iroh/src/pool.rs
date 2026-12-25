//! 中继池与碰头服务池（R127–R130）：多候选中继的探测、成员中继的准入、多碰头服务的发布与查询。

use crate::egress_guard;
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
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;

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
    let scheme = url.scheme().to_string();
    let step_timeout = egress_proxy::probe_timeout(proxy, PROBE_STEP_TIMEOUT);
    let started = Instant::now();
    if let Some(proxy) = proxy {
        let tcp_started = Instant::now();
        let resolution = egress_guard::DnsResolution { addrs: Vec::new(), resolver_source: "proxy", dns_server: None };
        match tokio::time::timeout(step_timeout, egress_proxy::connect(Some(proxy), &host, port)).await {
            Ok(Ok(_)) => {
                let tcp_ms = tcp_started.elapsed().as_millis();
                steps.push(step(
                    "tcp",
                    true,
                    started,
                    format!("{host}:{port} dns_ms=- resolver_source=proxy dns_server=- tcp_ms={tcp_ms} relay_scheme={scheme} via_caddy_hint=false"),
                ));
                egress_guard::emit_relay_egress(url.as_str(), &host, port, &resolution, true, "unknown");
            }
            Ok(Err(e)) => {
                steps.push(step("tcp", false, started, format!("{host}:{port} dns_ms=- resolver_source=proxy dns_server=- tcp_ms=- relay_scheme={scheme}：{e}")));
                egress_guard::emit_relay_egress(url.as_str(), &host, port, &resolution, true, "unknown");
                return finish_probe(&url, steps, false, None);
            }
            Err(_) => {
                steps.push(step("tcp", false, started, format!("{host}:{port} dns_ms=- resolver_source=proxy dns_server=- tcp_ms=- relay_scheme={scheme}：超时（黑洞或被丢弃）")));
                egress_guard::emit_relay_egress(url.as_str(), &host, port, &resolution, true, "unknown");
                return finish_probe(&url, steps, false, None);
            }
        }
    } else {
        let dns_started = Instant::now();
        let resolved = tokio::time::timeout(step_timeout, egress_guard::resolve_host_addrs(&host, port)).await;
        match resolved {
            Ok(Ok((addrs, resolution))) => {
                let dns_ms = dns_started.elapsed().as_millis();
                let tcp_started = Instant::now();
                let mut last_err: Option<String> = None;
                let mut ok = false;
                let mut bypass_observation = "unknown";
                for addr in addrs {
                    match tokio::time::timeout(step_timeout, egress_guard::connect_addr_observed(addr)).await {
                        Ok(Ok((_, mode))) => {
                            bypass_observation = mode;
                            ok = true;
                            break;
                        }
                        Ok(Err(e)) => {
                            if e.to_string().contains("relay_egress_blocked") {
                                let tcp_ms = tcp_started.elapsed().as_millis();
                                steps.push(step(
                                    "tcp",
                                    false,
                                    started,
                                    format!(
                                        "{host}:{port} dns_ms={dns_ms} resolver_source={} dns_server={} tcp_ms={tcp_ms} relay_scheme={scheme}：{e}",
                                        resolution.resolver_source,
                                        fmt_dns_server(resolution.dns_server)
                                    ),
                                ));
                                return finish_probe(&url, steps, false, None);
                            }
                            last_err = Some(e.to_string());
                        }
                        Err(_) => last_err = Some("超时（黑洞或被丢弃）".into()),
                    }
                }
                let tcp_ms = tcp_started.elapsed().as_millis();
                let detail_base = format!(
                    "{host}:{port} dns_ms={dns_ms} resolver_source={} dns_server={} tcp_ms={tcp_ms} relay_scheme={scheme} via_caddy_hint=false",
                    resolution.resolver_source,
                    fmt_dns_server(resolution.dns_server)
                );
                egress_guard::emit_relay_egress(url.as_str(), &host, port, &resolution, false, bypass_observation);
                if ok {
                    steps.push(step("tcp", true, started, detail_base));
                } else {
                    steps.push(step("tcp", false, started, format!("{detail_base}：{}", last_err.unwrap_or_else(|| "连接失败".into()))));
                    return finish_probe(&url, steps, false, None);
                }
            }
            Ok(Err(e)) => {
                let dns_ms = dns_started.elapsed().as_millis();
                let source = if e.to_string().contains("relay_egress_blocked") { "vpn-rejected" } else { "underlying-dns" };
                steps.push(step(
                    "tcp",
                    false,
                    started,
                    format!("{host}:{port} dns_ms={dns_ms} resolver_source={source} dns_server=- tcp_ms=- relay_scheme={scheme}：{e}"),
                ));
                return finish_probe(&url, steps, false, None);
            }
            Err(_) => {
                let dns_ms = dns_started.elapsed().as_millis();
                steps.push(step(
                    "tcp",
                    false,
                    started,
                    format!("{host}:{port} dns_ms={dns_ms} resolver_source=underlying-dns dns_server=- tcp_ms=- relay_scheme={scheme}：DNS 解析超时"),
                ));
                return finish_probe(&url, steps, false, None);
            }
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
            steps.push(step("relay_handshake", false, started, format!("临时端点创建失败：{e} tls_ms=- upgrade_ms=- register_ms=-")));
            return finish_probe(&url, steps, false, None);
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
        Ok(Ok(_)) => {
            let handshake_ms = started.elapsed().as_millis();
            steps.push(step(
                "relay_handshake",
                true,
                started,
                format!("两个临时端点都完成中继握手 tls_ms=- upgrade_ms=- register_ms={handshake_ms} handshake_ms={handshake_ms} relay_scheme={scheme}"),
            ));
        }
        Ok(Err(e)) => {
            steps.push(step("relay_handshake", false, started, format!("{e} tls_ms=- upgrade_ms=- register_ms=- relay_scheme={scheme}")));
            a.close().await;
            b.close().await;
            return finish_probe(&url, steps, false, None);
        }
        Err(_) => {
            steps.push(step("relay_handshake", false, started, format!("超时：中继没有完成握手（TLS 或中继协议） tls_ms=- upgrade_ms=- register_ms=- relay_scheme={scheme}")));
            a.close().await;
            b.close().await;
            return finish_probe(&url, steps, false, None);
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
        let connect_started = Instant::now();
        let conn = a.connect(addr, PROBE_ALPN).await.map_err(io_err)?;
        let forward_connect_ms = connect_started.elapsed().as_millis() as u64;
        let (mut send, mut recv) = conn.open_bi().await.map_err(io_err)?;
        let ping = Instant::now();
        send.write_all(b"nexus-relay-prob").await.map_err(io_err)?;
        let mut buf = [0u8; 16];
        recv.read_exact(&mut buf).await.map_err(io_err)?;
        let rtt = ping.elapsed();
        let path_rtt_ms = conn
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .map(|p| p.stats().rtt.as_millis() as u64);
        conn.close(0u32.into(), b"done");
        if &buf != b"nexus-relay-prob" {
            return Err(io_err("回显内容不一致"));
        }
        Ok((rtt, path_rtt_ms, forward_connect_ms))
    };
    let forward = tokio::time::timeout(step_timeout, async {
        tokio::select! {
            r = client => r,
            r = server => match r {
                Ok(()) => Err(io_err("对端提前结束")),
                Err(e) => Err(e),
            },
        }
    })
    .await;
    match forward {
        Ok(Ok((rtt, path_rtt_ms, forward_connect_ms))) => {
            let ms = rtt.as_millis().min(u32::MAX as u128) as u32;
            let echo_ms = rtt.as_millis() as u64;
            let path_text = path_rtt_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
            let overhead_text = path_rtt_ms
                .map(|p| echo_ms.saturating_sub(p).to_string())
                .unwrap_or_else(|| "-".into());
            steps.push(step(
                "relay_forward",
                true,
                started,
                format!(
                    "端到端加密往返 {ms}ms forward_connect_ms={forward_connect_ms} path_rtt_ms={path_text} overhead_ms={overhead_text} relay_scheme={scheme}"
                ),
            ));
            finish_probe(&url, steps, true, Some(ms))
        }
        Ok(Err(e)) => {
            steps.push(step("relay_forward", false, started, format!("转发失败：{e} forward_connect_ms=- path_rtt_ms=- overhead_ms=- relay_scheme={scheme}")));
            finish_probe(&url, steps, false, None)
        }
        Err(_) => {
            steps.push(step("relay_forward", false, started, format!("超时：中继没有转发数据（可能拒绝了未授权端点） forward_connect_ms=- path_rtt_ms=- overhead_ms=- relay_scheme={scheme}")));
            finish_probe(&url, steps, false, None)
        }
    }
}

fn fmt_dns_server(ip: Option<std::net::IpAddr>) -> String {
    ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
}

fn finish_probe(url: &RelayUrl, steps: Vec<ProbeStep>, ok: bool, rtt_ms: Option<u32>) -> EndpointProbe {
    let mut facts = serde_json::Map::new();
    for s in &steps {
        for token in s.detail.split_whitespace() {
            if let Some((k, v)) = token.split_once('=') {
                facts.entry(k.to_string()).or_insert_with(|| serde_json::json!(v));
            }
        }
    }
    let mut event = serde_json::json!({
        "relay": url.to_string(),
        "ok": ok,
        "rtt_ms": rtt_ms,
        "steps": steps.iter().map(|s| serde_json::json!({
            "name": s.name, "ok": s.ok, "elapsed_ms": s.elapsed_ms, "detail": s.detail
        })).collect::<Vec<_>>(),
    });
    if let Some(obj) = event.as_object_mut() {
        for (k, v) in facts {
            obj.entry(k).or_insert(v);
        }
    }
    nexus_fabric::diag::emit("relay.probe.breakdown", event);
    EndpointProbe { ok, steps, rtt_ms }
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
    /// R291：已下发 vendor 的池 path 集合（configured 健康中继子集）；
    /// 与 pool_pinned 分开记，任一变化都要重新下发。
    pub(crate) pool_path_relays: Vec<RelayUrl>,
    /// R288：当前登记在 Endpoint RelayMap 里的候选（隔离时移除、恢复时放回）。
    pub(crate) inserted: Vec<RelayUrl>,
    /// R289：成功 `/ping` 样本的 EWMA（毫秒）；仅成功样本更新。
    pub(crate) ping_ewma_ms: HashMap<RelayUrl, f64>,
    /// R289：最近一次探测时刻与结果（诊断展示）。
    pub(crate) last_probe: HashMap<RelayUrl, Instant>,
    pub(crate) last_probe_ok: HashMap<RelayUrl, bool>,
    /// R289：已连接但探测失败（降级，不隔离）。
    pub(crate) degraded: HashSet<RelayUrl>,
    pub(crate) degraded_detail: HashMap<RelayUrl, String>,
    /// R289：每条候选的下次探测时刻与正在探测标记（防重叠）。
    pub(crate) next_probe: HashMap<RelayUrl, Instant>,
    pub(crate) probing: HashSet<RelayUrl>,
    /// Selected path samples scoped to a connection and relay; only fresh deltas can request continuity assistance.
    pub(crate) path_rx: HashMap<(usize, RelayUrl), PathSample>,
    pub(crate) last_activity: HashMap<RelayUrl, Instant>,
    /// R289：恢复连续成功计数、最近成功时刻与恢复检查中标记。
    pub(crate) recovery_successes: HashMap<RelayUrl, u32>,
    pub(crate) last_recovery_success: HashMap<RelayUrl, Instant>,
    pub(crate) recovery_inflight: HashSet<RelayUrl>,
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
/// R289：探测间隔下限、超时上下限与隔离/恢复迟滞参数。
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(2);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(30);
const RELAY_PING_MIN_INTERVAL: Duration = Duration::from_secs(5);
const RELAY_PING_FLOOR_DIRECT: Duration = Duration::from_secs(5);
const RELAY_PING_CAP_DIRECT: Duration = Duration::from_secs(20);
const RELAY_PING_FLOOR_PROXY: Duration = Duration::from_secs(15);
const RELAY_PING_CAP_PROXY: Duration = Duration::from_secs(40);
const RELAY_CONNECTED_STABLE: Duration = Duration::from_secs(30);
const RELAY_FLAP_WINDOW: Duration = Duration::from_secs(120);
const RELAY_FLAP_FAIL_MIN: Duration = Duration::from_secs(15);
const RELAY_CONNECTION_FAIL_MIN: Duration = Duration::from_secs(15);
const RELAY_BLACKHOLE_FAIL_MIN: Duration = Duration::from_secs(30);
const RELAY_RECOVERY_INTERVAL: Duration = Duration::from_secs(2);
/// R292：已连接且有选中路径活动时跳过新建 `/ping` 的活动窗口。
const RELAY_PATH_ACTIVE_WINDOW: Duration = Duration::from_secs(30);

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

/// R289-A4：探测超时 = `clamp(4×EWMA, floor, cap)`；无样本用 floor。
/// 直连 floor 5s / cap 20s；经代理 floor 15s / cap 40s。
pub(crate) fn probe_timeout_for(ewma_ms: Option<f64>, proxied: bool) -> Duration {
    let (floor, cap) = if proxied {
        (RELAY_PING_FLOOR_PROXY, RELAY_PING_CAP_PROXY)
    } else {
        (RELAY_PING_FLOOR_DIRECT, RELAY_PING_CAP_DIRECT)
    };
    match ewma_ms.filter(|v| v.is_finite() && *v > 0.0) {
        None => floor,
        Some(ms) => {
            let raw = Duration::from_secs_f64((ms * 4.0 / 1000.0).min(u32::MAX as f64));
            raw.clamp(floor, cap)
        }
    }
}

/// R289：探测超时自适应 EWMA；成功样本才更新，失败不衰减样本。
pub(crate) fn update_probe_ewma(previous: Option<f64>, sample_ms: f64) -> f64 {
    match previous {
        Some(prev) if prev.is_finite() && prev > 0.0 => 0.75 * prev + 0.25 * sample_ms.max(0.0),
        _ => sample_ms.max(0.0),
    }
}

/// 探测间隔：不短于 5s，且不短于该候选当前探测超时，避免长超时期间重叠。
pub(crate) fn probe_interval(timeout: Duration) -> Duration {
    timeout.max(RELAY_PING_MIN_INTERVAL)
}

/// A stalled path is a continuity hint, never proof a relay should be removed.
/// A fresh TX delta starts the observation; another fresh TX delta after
/// sustained silence is needed. Idle samples, new paths and counter resets
/// cannot create evidence. RX progress always clears suspicion.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PathSample {
    rx: u64,
    tx: u64,
    first_tx: Option<Instant>,
    last_tx: Option<Instant>,
    suspect: bool,
}

fn observe_path(samples: &mut HashMap<(usize, RelayUrl), PathSample>, key: (usize, RelayUrl),
                rx: u64, tx: u64, now: Instant) -> (bool, bool) {
    let Some(sample) = samples.get_mut(&key) else {
        samples.insert(key, PathSample { rx, tx, first_tx: None, last_tx: None, suspect: false });
        return (false, false);
    };
    let reset = rx < sample.rx || tx < sample.tx;
    let received = !reset && rx > sample.rx;
    let sent = !reset && tx > sample.tx;
    sample.rx = rx;
    sample.tx = tx;
    if reset || received {
        sample.first_tx = None;
        sample.last_tx = None;
        sample.suspect = false;
    } else if sent {
        // Bound the observation window; no historical send can justify a new suspicion.
        if sample.last_tx.is_none_or(|at| now.duration_since(at) > Duration::from_secs(8)) {
            sample.first_tx = Some(now);
            sample.suspect = false;
        }
        let first = *sample.first_tx.get_or_insert(now);
        sample.last_tx = Some(now);
        if now.duration_since(first) >= Duration::from_secs(3) {
            sample.suspect = true;
        }
    } else if sample.last_tx.is_some_and(|at| now.duration_since(at) > Duration::from_secs(2)) {
        sample.suspect = false;
    }
    (received, sample.suspect)
}

/// R292：已连接且 30s 内有选中路径活动证据的候选跳过新建 TCP/TLS `/ping`。
pub(crate) fn skip_probe_while_active(connected: bool, last_activity: Option<Instant>, now: Instant) -> bool {
    connected
        && last_activity
            .is_some_and(|at| now.saturating_duration_since(at) <= RELAY_PATH_ACTIVE_WINDOW)
}

/// R289-A3：恢复连续成功迟滞与退避（纯函数，虚拟时间可测）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryStep {
    pub recovered: bool,
    pub successes: u32,
    pub backoff: Duration,
    /// 下次恢复检查的延迟；`None` 表示已恢复，不再排队。
    pub delay: Option<Duration>,
}

/// 一次恢复检查后的状态转移：
/// - 成功 1 次只记录并安排 2s 后复查，不恢复；
/// - 连续第 2 次成功且两次间隔 ≥2s 才恢复；
/// - 任一失败清零连续计数并把退避翻倍（2s 起、封顶 30s）。
pub(crate) fn recovery_step(
    success: bool,
    previous_successes: u32,
    since_last_success: Option<Duration>,
    backoff: Duration,
) -> RecoveryStep {
    let backoff = backoff.clamp(RELAY_BACKOFF_MIN, RELAY_BACKOFF_MAX);
    if !success {
        let next_backoff = (backoff * 2).min(RELAY_BACKOFF_MAX);
        return RecoveryStep { recovered: false, successes: 0, backoff: next_backoff, delay: Some(next_backoff) };
    }
    if previous_successes == 0 {
        return RecoveryStep {
            recovered: false,
            successes: 1,
            backoff,
            delay: Some(RELAY_RECOVERY_INTERVAL),
        };
    }
    let elapsed = since_last_success.unwrap_or(Duration::ZERO);
    if elapsed >= RELAY_RECOVERY_INTERVAL {
        RecoveryStep { recovered: true, successes: previous_successes + 1, backoff, delay: None }
    } else {
        RecoveryStep {
            recovered: false,
            successes: previous_successes,
            backoff,
            delay: Some(RELAY_RECOVERY_INTERVAL - elapsed),
        }
    }
}

/// R289-A2：隔离门槛的纯逻辑输入。
#[derive(Clone, Copy, Debug)]
pub(crate) struct IsolationInput<'a> {
    pub connected: bool,
    pub has_error: bool,
    pub last_error: Option<&'a str>,
    pub consecutive_failures: u32,
    pub failing_for: Duration,
    pub probe_timeout: Duration,
    pub alternatives: usize,
    pub blackhole: bool,
    pub flap: bool,
}

/// R289：只有同时满足备选、连续失败次数与持续时间才隔离；
/// 已连接且无连接级错误/黑洞证据时，探测失败永不单独隔离。
pub(crate) fn isolation_reason(i: IsolationInput<'_>) -> Option<&'static str> {
    if i.alternatives == 0 {
        return None;
    }
    let connection_failed = !i.connected || i.has_error;
    if connection_failed {
        let need_for = RELAY_CONNECTION_FAIL_MIN.max(i.probe_timeout.saturating_mul(2));
        if i.consecutive_failures >= 3 && i.failing_for >= need_for {
            let dns = i
                .last_error
                .is_some_and(|e| e.contains("DNS") || e.contains("解析"));
            return Some(if dns { "dns" } else { "connection" });
        }
        return None;
    }
    if i.blackhole {
        let need_for = RELAY_BLACKHOLE_FAIL_MIN.max(i.probe_timeout.saturating_mul(3));
        if i.consecutive_failures >= 5 && i.failing_for >= need_for {
            return Some("blackhole");
        }
        return None;
    }
    if i.flap && i.failing_for >= RELAY_FLAP_FAIL_MIN {
        return Some("flap");
    }
    None
}

fn health_event(kind: &'static str, url: &RelayUrl, result: &'static str, detail: Option<String>) -> nexus_fabric::FabricEvent {
    nexus_fabric::diag::emit(kind, nexus_fabric::diag::json!({ "relay": url.to_string(), "result": result, "detail": detail }));
    nexus_fabric::FabricEvent { kind, node: None, path: Some("relay"), candidate: Some(url.to_string()), result, detail }
}

async fn tcp_alive(url: &RelayUrl, proxy: Option<&ProxyEndpoint>, probe_timeout: Duration) -> bool {
    let Some((host, port)) = host_port(url) else { return false };
    // R289：直连预算 clamp(timeout/2, 2s, 5s)，经代理 floor 15s / cap 40s。
    let budget = match proxy {
        Some(_) => egress_proxy::probe_timeout(proxy, probe_timeout / 2).min(RELAY_PING_CAP_PROXY),
        None => (probe_timeout / 2).clamp(Duration::from_secs(2), Duration::from_secs(5)),
    };
    matches!(tokio::time::timeout(budget, egress_proxy::connect(proxy, &host, port)).await, Ok(Ok(_)))
}

/// 一次优先档选择的结果（R191）：(优先档中继, 当前档优先级, 自有候选及优先级与隔离状态, 公共后备及隔离状态)。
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

/// 优先作为 home 的中继（R182、R191、R269）...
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

/// 使用自有中继的 R191 优先档（R269）...
fn preferred_home(
    configured: &[(RelayUrl, u8)], _fallback: &[RelayUrl], quarantined: &HashMap<RelayUrl, (Instant, Duration)>,
) -> (Vec<RelayUrl>, Option<u8>) {
    (preferred_relays(configured, quarantined), preferred_priority(configured, quarantined))
}

/// 清掉已不在候选集里的中继的健康累计（R289）：候选被配置移除后
/// connected/flap/failing/ping ewma 残留会在它日后重新加入时误伤。
fn prune_health(h: &mut RelayHealth) {
    let candidates: HashSet<RelayUrl> = h.candidates().into_iter().collect();
    h.connected_since.retain(|u, _| candidates.contains(u));
    h.flap.retain(|u, _| candidates.contains(u));
    h.failing_since.retain(|u, _| candidates.contains(u));
    h.ping_failures.retain(|u, _| candidates.contains(u));
    h.ping_ewma_ms.retain(|u, _| candidates.contains(u));
    h.degraded.retain(|u| candidates.contains(u));
    h.degraded_detail.retain(|u, _| candidates.contains(u));
    h.next_probe.retain(|u, _| candidates.contains(u));
    h.path_rx.retain(|(_, u), _| candidates.contains(u));
    h.last_activity.retain(|u, _| candidates.contains(u));
    h.recovery_successes.retain(|u, _| candidates.contains(u));
    h.last_recovery_success.retain(|u, _| candidates.contains(u));
    h.probing.retain(|u| candidates.contains(u));
    h.recovery_inflight.retain(|u| candidates.contains(u));
}

/// R289：记录一次 `/ping` 探测结果并更新 EWMA、连续失败与下次探测时刻。
/// 返回本次失败是否来自 DNS（用于诊断详情）。
pub(crate) fn record_probe_result(
    h: &mut RelayHealth,
    url: &RelayUrl,
    ok: bool,
    sample_ms: Option<f64>,
    now: Instant,
    proxied: bool,
) {
    h.last_probe.insert(url.clone(), now);
    h.last_probe_ok.insert(url.clone(), ok);
    if ok {
        if let Some(sample) = sample_ms {
            let prev = h.ping_ewma_ms.get(url).copied();
            h.ping_ewma_ms.insert(url.clone(), update_probe_ewma(prev, sample));
        }
        h.ping_failures.remove(url);
        h.failing_since.remove(url);
        h.degraded.remove(url);
        h.degraded_detail.remove(url);
    } else {
        let n = h.ping_failures.entry(url.clone()).or_insert(0);
        *n = n.saturating_add(1);
        h.failing_since.entry(url.clone()).or_insert(now);
        if h.connected_since.contains_key(url) {
            h.degraded.insert(url.clone());
            h.degraded_detail.insert(url.clone(), "探测失败但连接仍可用（已降级，等待复查）".into());
        }
    }
    let timeout = probe_timeout_for(h.ping_ewma_ms.get(url).copied(), proxied);
    h.next_probe.insert(url.clone(), now + probe_interval(timeout));
}

/// R289：状态 tick 更新稳定窗口、flap 累计与 failing 计时（直连/代理同规则）。
pub(crate) fn on_status_tick(
    h: &mut RelayHealth,
    url: &RelayUrl,
    status_present: bool,
    connected: bool,
    has_error: bool,
    now: Instant,
) {
    if !status_present {
        // 主动降级/配置移除不是断开：不计 flap，清累计。
        h.connected_since.remove(url);
        h.flap.remove(url);
        h.failing_since.remove(url);
        return;
    }
    if connected {
        let since = *h.connected_since.entry(url.clone()).or_insert(now);
        if now.duration_since(since) >= RELAY_CONNECTED_STABLE {
            h.failing_since.remove(url);
            h.flap.remove(url);
        }
        return;
    }
    // 未连接/连接错误：若上一段 connected 未满稳定窗口，累计一次不稳定断开。
    if let Some(since) = h.connected_since.remove(url) {
        if now.duration_since(since) < RELAY_CONNECTED_STABLE {
            let entry = h.flap.entry(url.clone()).or_insert((now, 0));
            if now.duration_since(entry.0) > RELAY_FLAP_WINDOW {
                *entry = (now, 0);
            }
            entry.1 = entry.1.saturating_add(1);
        } else {
            h.flap.remove(url);
        }
    }
    if has_error || h.ping_failures.get(url).copied().unwrap_or(0) > 0 {
        h.failing_since.entry(url.clone()).or_insert(now);
    }
}

/// R289：当前 flap 计数是否达到阈值（120s 窗口内 ≥3 次短断开且 failing ≥15s）。
fn flap_dead(h: &RelayHealth, url: &RelayUrl, now: Instant) -> bool {
    let Some((first, count)) = h.flap.get(url).copied() else { return false };
    if now.duration_since(first) > RELAY_FLAP_WINDOW || count < 3 {
        return false;
    }
    h.failing_since
        .get(url)
        .is_some_and(|since| now.duration_since(*since) >= RELAY_FLAP_FAIL_MIN)
}

/// R289：监控每 tick 对一条候选评估健康与隔离门槛；状态消失只清累计不隔离。
pub(crate) fn evaluate_relay(
    h: &mut RelayHealth,
    url: &RelayUrl,
    status: Option<(bool, Option<&str>)>,
    proxied: bool,
    now: Instant,
    alternatives: usize,
    blackhole: bool,
) -> Option<&'static str> {
    let (connected, has_error, last_error) = match status {
        Some((connected, error)) => (connected, error.is_some(), error),
        None => {
            on_status_tick(h, url, false, false, false, now);
            h.degraded.remove(url);
            h.degraded_detail.remove(url);
            return None;
        }
    };
    on_status_tick(h, url, true, connected, has_error, now);
    let failures = h.ping_failures.get(url).copied().unwrap_or(0);
    if connected && !has_error {
        let failing_for = h.failing_since.get(url).map(|s| now.duration_since(*s)).unwrap_or_default();
        if failures > 0 {
            h.degraded.insert(url.clone());
            let detail = last_error
                .map(|e| format!("探测失败但连接仍可用（已降级，等待复查）：{e}"))
                .unwrap_or_else(|| "探测失败但连接仍可用（已降级，等待复查）".into());
            h.degraded_detail.insert(url.clone(), detail);
        } else if failing_for == Duration::ZERO {
            h.degraded.remove(url);
            h.degraded_detail.remove(url);
        }
    }
    let failing_for = h.failing_since.get(url).map(|s| now.duration_since(*s)).unwrap_or_default();
    let timeout = probe_timeout_for(h.ping_ewma_ms.get(url).copied(), proxied);
    isolation_reason(IsolationInput {
        connected,
        has_error,
        last_error,
        consecutive_failures: failures,
        failing_for,
        probe_timeout: timeout,
        alternatives,
        blackhole,
        flap: flap_dead(h, url, now),
    })
}

/// R289：隔离候选：清空连续计数并进入 2s 起退避，只记一条 `relay.candidate.unhealthy`。
pub(crate) fn quarantine_candidate(
    h: &mut RelayHealth,
    url: &RelayUrl,
    reason: &'static str,
    err_text: Option<&str>,
    now: Instant,
) {
    let detail = match reason {
        "dns" => Some(err_text.map(str::to_string).unwrap_or_else(|| "DNS 解析失败".into())),
        "connection" => Some(err_text.map(str::to_string).unwrap_or_else(|| "中继连接失败".into())),
        "blackhole" => Some("中继连接仍在但探测连续失败且选中路径 5 秒内无接收数据（疑似黑洞）".to_string()),
        "flap" => Some("中继反复短断开重连（flap）".to_string()),
        _ => err_text.map(str::to_string),
    };
    h.ping_failures.remove(url);
    h.failing_since.remove(url);
    h.connected_since.remove(url);
    h.flap.remove(url);
    h.degraded.remove(url);
    h.path_rx.retain(|(_, u), _| u != url);
    h.last_activity.remove(url);
    h.recovery_successes.remove(url);
    h.last_recovery_success.remove(url);
    h.inserted.retain(|u| u != url);
    h.quarantined.insert(url.clone(), (now + RELAY_BACKOFF_MIN, RELAY_BACKOFF_MIN));
    h.events.push(health_event("relay.candidate.unhealthy", url, "failed", detail));
}

/// R289：应用一次恢复检查结果；返回 `true` 表示连续两次成功（间隔 ≥2s）已恢复，
/// 调用方应把候选放回 RelayMap。仅恢复迁移记一条 `relay.candidate.recovered`。
pub(crate) fn apply_recovery_result(
    h: &mut RelayHealth,
    url: &RelayUrl,
    alive: bool,
    sample_ms: Option<f64>,
    now: Instant,
) -> bool {
    let Some((_, backoff)) = h.quarantined.get(url).copied() else { return false };
    let prev_successes = h.recovery_successes.get(url).copied().unwrap_or(0);
    let since_last = h.last_recovery_success.get(url).map(|t| now.duration_since(*t));
    let step = recovery_step(alive, prev_successes, since_last, backoff);
    if alive {
        if let Some(sample) = sample_ms {
            let prev = h.ping_ewma_ms.get(url).copied();
            h.ping_ewma_ms.insert(url.clone(), update_probe_ewma(prev, sample));
        }
        h.ping_failures.remove(url);
        h.failing_since.remove(url);
        h.degraded.remove(url);
        h.degraded_detail.remove(url);
    }
    if step.recovered {
        h.quarantined.remove(url);
        h.recovery_successes.remove(url);
        h.last_recovery_success.remove(url);
        h.connected_since.remove(url);
        h.flap.remove(url);
        h.failing_since.remove(url);
        h.ping_failures.remove(url);
        h.path_rx.retain(|(_, u), _| u != url);
        h.last_activity.remove(url);
        h.degraded.remove(url);
        h.degraded_detail.remove(url);
        h.next_probe.remove(url);
        if !h.inserted.contains(url) {
            h.inserted.push(url.clone());
        }
        h.events.push(health_event("relay.candidate.recovered", url, "recovered", None));
        true
    } else {
        if step.successes > 0 {
            h.recovery_successes.insert(url.clone(), step.successes);
            if prev_successes == 0 {
                h.last_recovery_success.insert(url.clone(), now);
            }
        } else {
            h.recovery_successes.insert(url.clone(), 0);
            h.last_recovery_success.remove(url);
        }
        let delay = step.delay.unwrap_or(RELAY_RECOVERY_INTERVAL);
        h.quarantined.insert(url.clone(), (now + delay, step.backoff));
        false
    }
}

/// 后台检查中继健康，直到端点关闭。
pub(crate) async fn monitor_relays(ep: Endpoint, health: Arc<Mutex<RelayHealth>>, proxy: Option<ProxyEndpoint>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let tls_config = ep.tls_config().clone();
    let mut applied_assist: Option<(Option<RelayUrl>, Option<RelayUrl>, Vec<RelayUrl>)> = None;
    let mut applied_home_degraded: Option<Option<RelayUrl>> = None;
    // 任一变化都记 diag 说明选择理由（R191）。
    let mut applied_preferred: Option<PreferredSelection> = None;
    type ProbeResult = (RelayUrl, bool, Option<f64>);
    type ProbeFuture = futures_util::future::BoxFuture<'static, ProbeResult>;
    let mut probes: FuturesUnordered<ProbeFuture> = FuturesUnordered::new();
    let mut recoveries: FuturesUnordered<ProbeFuture> = FuturesUnordered::new();
    loop {
        tokio::select! {
            _ = ep.closed() => return,
            Some((url, ok, sample)) = probes.next(), if !probes.is_empty() => {
                let now = Instant::now();
                let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
                h.probing.remove(&url);
                record_probe_result(&mut h, &url, ok, sample, now, proxy.is_some());
                continue;
            }
            Some((url, alive, sample)) = recoveries.next(), if !recoveries.is_empty() => {
                let now = Instant::now();
                let recovered = {
                    let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
                    h.recovery_inflight.remove(&url);
                    if h.is_candidate(&url) {
                        apply_recovery_result(&mut h, &url, alive, sample, now)
                    } else {
                        h.quarantined.remove(&url);
                        h.recovery_successes.remove(&url);
                        h.last_recovery_success.remove(&url);
                        false
                    }
                };
                if recovered {
                    let config = iroh::defaults::prod::default_relay_map()
                        .get(&url)
                        .map(|c| (*c).clone())
                        .unwrap_or_else(|| iroh::RelayConfig::new(url.clone(), None));
                    ep.insert_relay(url.clone(), Arc::new(config)).await;
                }
                continue;
            }
            _ = tick.tick() => {}
        }
        // R182、R191/R288：自有中继的优选档位仅用于路径偏好，不再阻止非 home 中继保持连接。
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
        let selection = (preferred.clone(), tier, candidates, fallback);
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
                    Some(tier) => format!("未被隔离的候选中最低优先级档 {tier}，同档按测得延迟选首选"),
                    None if candidates.is_empty() => "没有配置自有中继候选，在公共后备中选择首选".to_string(),
                    None => "自有中继候选全部被隔离，回退到公共后备中选择首选".to_string(),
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
            applied_preferred = Some((preferred.clone(), *tier, selection.2.clone(), selection.3.clone()));
        }
        // R288：所有池内候选（含公共后备）保持已连接，状态来自共享池 watcher。
        let home_statuses = ep.home_relay_status().get();
        let mut statuses = ep.nexus_relay_pool_status().get();
        for s in &home_statuses {
            if !statuses.iter().any(|x| x.url() == s.url()) {
                statuses.push(s.clone());
            }
        }
        // R289/R127：内部首选中继连接仍在但应用层探测持续失败（降级）时，不隔离也不拆路径，
        // 只让 vendor 内部首选标记切到另一个已连接池内中继（用户面不再暴露 home 概念）。
        let degraded_home: Option<RelayUrl> = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            home_statuses
                .iter()
                .find(|s| h.degraded.contains(s.url()))
                .map(|s| s.url().clone())
        };
        if applied_home_degraded.as_ref() != Some(&degraded_home) {
            ep.nexus_set_home_degraded(degraded_home.clone());
            applied_home_degraded = Some(degraded_home);
        }
        let desired_pin: Vec<RelayUrl> = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for u in h
                .configured
                .iter()
                .map(|(u, _)| u)
                .chain(h.fallback.iter())
                .filter(|u| !h.quarantined.contains_key(*u))
            {
                if !out.contains(u) {
                    out.push(u.clone());
                }
            }
            out
        };
        // R291：池 path 只开 configured 健康中继；公共后备只 pin 保持
        // 连接，隔离/移除的 configured 中继离开 path 集合后 vendor
        // 关闭其已开 path，把配额还给直连/custom。
        let desired_path: Vec<RelayUrl> = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for (u, _) in h.configured.iter() {
                if !h.quarantined.contains_key(u) && !out.contains(u) {
                    out.push(u.clone());
                }
            }
            out
        };
        let pin_changed = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.pool_pinned != desired_pin || h.pool_path_relays != desired_path
        };
        if pin_changed {
            ep.nexus_set_pool_relays(desired_pin.clone(), desired_path.clone()).await;
            let own: Vec<RelayUrl> = {
                let h = health.lock().unwrap_or_else(|e| e.into_inner());
                h.configured
                    .iter()
                    .map(|(u, _)| u.clone())
                    .filter(|u| !h.quarantined.contains_key(u))
                    .collect()
            };
            ep.nexus_set_own_relays(own);
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            h.pool_pinned = desired_pin.clone();
            h.pool_path_relays = desired_path.clone();
        }
        let now = Instant::now();
        // Fresh per-connection TX/RX deltas may request non-destructive continuity assistance.
        let mut stalled_paths = HashSet::new();
        let mut monitored: HashSet<RelayUrl> = desired_pin.iter().cloned().collect();
        for s in &statuses {
            if health.lock().unwrap_or_else(|e| e.into_inner()).is_candidate(s.url()) {
                monitored.insert(s.url().clone());
            }
        }
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            let mut rx_seen = Vec::new();
            h.connections.retain(|id, weak| {
                let Some(conn) = weak.upgrade() else { return false };
                if conn.close_reason().is_some() {
                    return false;
                }
                for path in conn.paths().iter().filter(|p| p.is_selected()) {
                    if let iroh::TransportAddr::Relay(url) = path.remote_addr() {
                        let stats = path.stats();
                        rx_seen.push(((*id, url.clone()), stats.udp_rx.bytes, stats.udp_tx.bytes));
                    }
                }
                true
            });
            let mut selected_now = HashSet::new();
            for (key, rx, tx) in rx_seen {
                let (received, stalled) = observe_path(&mut h.path_rx, key.clone(), rx, tx, now);
                if stalled {
                    stalled_paths.insert(key.1.clone());
                }
                if received {
                    h.last_activity.insert(key.1.clone(), now);
                }
                selected_now.insert(key);
            }
            h.path_rx.retain(|key, _| selected_now.contains(key));
            monitored.retain(|url| h.is_candidate(url) && !h.quarantined.contains_key(url));
            prune_health(&mut h);
        }
        // R289：隔离判定。
        let mut to_remove = Vec::new();
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            for url in monitored.iter() {
                if h.quarantined.contains_key(url) {
                    continue;
                }
                let status = statuses.iter().find(|s| s.url() == url);
                let err_text = status.and_then(|s| s.last_error()).map(|e| format!("{e:#}"));
                let status_tuple = status.map(|s| (s.is_connected(), err_text.as_deref()));
                let alternatives = h
                    .candidates()
                    .iter()
                    .filter(|u| *u != url && !h.quarantined.contains_key(*u))
                    .count();
                // No authenticated request/response evidence for blackhole isolation yet.
                let blackhole = false;
                let verdict = evaluate_relay(
                    &mut h,
                    url,
                    status_tuple,
                    proxy.is_some(),
                    now,
                    alternatives,
                    blackhole,
                );
                if let Some(reason) = verdict {
                    if !h.is_candidate(url) {
                        continue;
                    }
                    quarantine_candidate(&mut h, url, reason, err_text.as_deref(), now);
                    to_remove.push(url.clone());
                }
            }
        }
        for url in to_remove {
            ep.remove_relay(&url).await;
        }
        // 计划下一轮 `/ping`（每条候选独立超时、同轮不重叠、间隔 ≥ max(5s, timeout)）。
        let proxied = proxy.is_some();
        let mut to_probe: Vec<(RelayUrl, Duration)> = Vec::new();
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            let active: Vec<RelayUrl> = desired_pin.to_vec();
            for url in active {
                if h.quarantined.contains_key(&url) || h.probing.contains(&url) {
                    continue;
                }
                let timeout = probe_timeout_for(h.ping_ewma_ms.get(&url).copied(), proxied);
                let connected = statuses
                    .iter()
                    .find(|s| s.url() == &url)
                    .is_some_and(|s| s.is_connected());
                if skip_probe_while_active(connected, h.last_activity.get(&url).copied(), now) {
                    let next = h.next_probe.entry(url.clone()).or_insert(now + probe_interval(timeout));
                    if *next <= now {
                        *next = now + probe_interval(timeout);
                    }
                    continue;
                }
                let due = h.next_probe.get(&url).is_none_or(|t| *t <= now);
                if due {
                    h.probing.insert(url.clone());
                    to_probe.push((url, timeout));
                }
            }
        }
        for (url, timeout) in to_probe {
            let proxy = proxy.clone();
            let tls = tls_config.clone();
            probes.push(Box::pin(async move {
                let started = Instant::now();
                let ok = crate::discovery::relay_ping(url.as_str(), &tls, timeout, proxy.as_ref()).await.is_ok();
                let sample = ok.then(|| started.elapsed().as_secs_f64() * 1000.0);
                (url, ok, sample)
            }));
        }
        // 恢复检查：到期且不在进行中的隔离候选异步探测（TCP + /ping），连续两次成功才恢复。
        let mut due_recovery: Vec<(RelayUrl, Duration)> = Vec::new();
        {
            let mut h = health.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let due: Vec<RelayUrl> = h
                .quarantined
                .iter()
                .filter(|(u, (next, _))| *next <= now && !h.recovery_inflight.contains(*u))
                .map(|(u, _)| u.clone())
                .collect();
            for url in due {
                h.recovery_inflight.insert(url.clone());
                let timeout = probe_timeout_for(h.ping_ewma_ms.get(&url).copied(), proxied);
                due_recovery.push((url, timeout));
            }
        }
        for (url, timeout) in due_recovery {
            let proxy = proxy.clone();
            let tls = tls_config.clone();
            recoveries.push(Box::pin(async move {
                let alive_tcp = tcp_alive(&url, proxy.as_ref(), timeout).await;
                let started = Instant::now();
                let ping_ok = alive_tcp
                    && crate::discovery::relay_ping(url.as_str(), &tls, timeout, proxy.as_ref()).await.is_ok();
                let sample = ping_ok.then(|| started.elapsed().as_secs_f64() * 1000.0);
                (url, alive_tcp && ping_ok, sample)
            }));
        }
        // 故障切换辅助：failed 列出全部隔离中继 + 路径层已失败的中继（连接级错误或
        // 选中路径疑似黑洞），无需等隔离门槛完成即可让其它已连接池内中继承载路径（R288/R289）。
        let assist = {
            let h = health.lock().unwrap_or_else(|e| e.into_inner());
            let mut failed: HashSet<RelayUrl> = h.quarantined.keys().cloned().collect();
            // A path stall can ask the vendor to try an alternate, but never remove a relay.
            failed.extend(stalled_paths.iter().cloned());
            for s in &statuses {
                if h.is_candidate(s.url()) && !s.is_connected() && s.last_error().is_some() {
                    failed.insert(s.url().clone());
                }
            }
            let mut failed: Vec<_> = failed.into_iter().collect();
            failed.sort();
            let standby = if !failed.is_empty() {
                h.candidates().iter().find(|u| !failed.contains(*u)).cloned()
            } else if h.hot_standby {
                h.candidates().iter().find(|u| !home_statuses.iter().any(|s| s.url() == *u)).cloned()
            } else {
                None
            };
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

    // covers: R289 F289-1
    #[test]
    fn probe_timeout_scales_with_ewma_and_bounds() {
        assert_eq!(probe_timeout_for(None, false), Duration::from_secs(5));
        assert_eq!(probe_timeout_for(Some(100.0), false), Duration::from_secs(5));
        assert_eq!(probe_timeout_for(Some(1000.0), false), Duration::from_secs(5));
        assert_eq!(probe_timeout_for(Some(2000.0), false), Duration::from_secs(8));
        assert_eq!(probe_timeout_for(Some(5000.0), false), Duration::from_secs(20));
        assert_eq!(probe_timeout_for(Some(9000.0), false), Duration::from_secs(20));
        assert_eq!(probe_timeout_for(None, true), Duration::from_secs(15));
        assert_eq!(probe_timeout_for(Some(1000.0), true), Duration::from_secs(15));
        assert_eq!(probe_timeout_for(Some(6400.0), true), Duration::from_secs_f64(25.6));
        assert_eq!(probe_timeout_for(Some(20000.0), true), Duration::from_secs(40));
        assert_eq!(update_probe_ewma(None, 100.0), 100.0);
        assert_eq!(update_probe_ewma(Some(100.0), 300.0), 150.0);
        assert_eq!(probe_interval(Duration::from_secs(2)), Duration::from_secs(5));
        assert_eq!(probe_interval(Duration::from_secs(8)), Duration::from_secs(8));
    }

    // covers: R289 F289-2, R254
    #[test]
    fn connected_ping_failures_never_isolate_and_isolation_boundaries() {
        for proxied in [false, true] {
            let url: RelayUrl = "https://relay-a.example".parse().unwrap();
            let mut h = RelayHealth::default();
            let t0 = Instant::now();
            assert_eq!(evaluate_relay(&mut h, &url, Some((true, None)), proxied, t0, 2, false), None);
            for i in 0..5u64 {
                let now = t0 + Duration::from_secs(1 + i * 5);
                record_probe_result(&mut h, &url, false, None, now, proxied);
                assert_eq!(
                    evaluate_relay(&mut h, &url, Some((true, None)), proxied, now, 2, false),
                    None,
                    "已连接探测失败不得隔离（proxied={proxied}）"
                );
            }
            assert!(h.quarantined.is_empty());
            assert!(h.degraded.contains(&url), "只进入降级");
            assert!(h.events.is_empty(), "降级不产生 unhealthy 事件");
        }
        let timeout = Duration::from_secs(5);
        let input = |connected, has_error, last_error, failures, failing_for, alternatives, blackhole, flap| IsolationInput {
            connected,
            has_error,
            last_error,
            consecutive_failures: failures,
            failing_for,
            probe_timeout: timeout,
            alternatives,
            blackhole,
            flap,
        };
        // 连接级失败：2 次或持续时间不足不隔离；第 3 次且满 max(15s,2×timeout) 才隔离。
        assert_eq!(isolation_reason(input(false, true, Some("连接失败"), 2, Duration::from_secs(60), 1, false, false)), None);
        assert_eq!(isolation_reason(input(false, true, Some("连接失败"), 3, Duration::from_secs(9), 1, false, false)), None);
        assert_eq!(
            isolation_reason(input(false, true, Some("连接失败"), 3, Duration::from_secs(15), 1, false, false)),
            Some("connection")
        );
        assert_eq!(
            isolation_reason(input(false, true, Some("DNS 解析超时"), 3, Duration::from_secs(15), 1, false, false)),
            Some("dns")
        );
        // 无备选时永不隔离。
        assert_eq!(isolation_reason(input(false, true, Some("连接失败"), 60, Duration::from_secs(600), 0, false, false)), None);
        // 已连接黑洞：4 次或 <30s 不隔离；5 次且 ≥max(30s,3×timeout) 才隔离。
        assert_eq!(isolation_reason(input(true, false, None, 4, Duration::from_secs(60), 1, true, false)), None);
        assert_eq!(isolation_reason(input(true, false, None, 5, Duration::from_secs(29), 1, true, false)), None);
        assert_eq!(
            isolation_reason(input(true, false, None, 5, Duration::from_secs(30), 1, true, false)),
            Some("blackhole")
        );
        assert_eq!(isolation_reason(input(true, false, None, 100, Duration::from_secs(600), 1, false, false)), None);
        // flap 需窗口内 3 次短断开且 failing ≥15s。
        assert_eq!(isolation_reason(input(true, false, None, 0, Duration::from_secs(14), 1, false, true)), None);
        assert_eq!(
            isolation_reason(input(true, false, None, 0, Duration::from_secs(15), 1, false, true)),
            Some("flap")
        );
    }

    // covers: R289 F289-3
    #[test]
    fn recovery_requires_two_successes_and_doubles_backoff() {
        let min = Duration::from_secs(2);
        let mut backoff = min;
        for expected in [4u64, 8, 16, 30, 30] {
            let step = recovery_step(false, 0, None, backoff);
            backoff = step.backoff;
            assert!(!step.recovered);
            assert_eq!(step.successes, 0);
            assert_eq!(backoff, Duration::from_secs(expected));
            assert_eq!(step.delay, Some(backoff));
        }
        let first = recovery_step(true, 0, None, min);
        assert!(!first.recovered, "单次成功不得恢复");
        assert_eq!(first.successes, 1);
        assert_eq!(first.delay, Some(Duration::from_secs(2)));
        let early = recovery_step(true, 1, Some(Duration::from_millis(500)), min);
        assert!(!early.recovered);
        assert_eq!(early.successes, 1);
        assert_eq!(early.delay, Some(Duration::from_millis(1500)));
        let ok = recovery_step(true, 1, Some(Duration::from_secs(2)), min);
        assert!(ok.recovered);

        // 事件：只记一次 recovered；单次成功不产生事件。
        let url: RelayUrl = "https://relay-a.example".parse().unwrap();
        let mut h = RelayHealth::default();
        let now = Instant::now();
        h.inserted.push(url.clone());
        h.quarantined.insert(url.clone(), (now + min, min));
        assert!(!apply_recovery_result(&mut h, &url, true, Some(10.0), now + min));
        assert!(h.quarantined.contains_key(&url));
        assert_eq!(h.events.len(), 0);
        assert!(!apply_recovery_result(&mut h, &url, false, None, now + Duration::from_secs(3)));
        assert_eq!(h.quarantined.get(&url).unwrap().1, Duration::from_secs(4));
        assert_eq!(h.events.len(), 0);
        let base = now + Duration::from_secs(20);
        assert!(!apply_recovery_result(&mut h, &url, true, Some(10.0), base));
        assert!(h.quarantined.contains_key(&url));
        assert!(apply_recovery_result(&mut h, &url, true, Some(10.0), base + Duration::from_secs(2)));
        assert!(!h.quarantined.contains_key(&url));
        assert_eq!(h.events.iter().filter(|e| e.kind == "relay.candidate.recovered").count(), 1);
        assert_eq!(h.events.iter().filter(|e| e.kind == "relay.candidate.unhealthy").count(), 0);
        assert_eq!(h.events.iter().filter(|e| e.kind == "relay.home.changed").count(), 0);
    }

    // covers: R289 F289-3, R254
    #[test]
    fn flap_and_stability_window_unified_for_direct_and_proxy() {
        for proxied in [false, true] {
            let url: RelayUrl = "https://relay-a.example".parse().unwrap();
            let t0 = Instant::now();
            let s = Duration::from_secs;
            // 稳定满 30s 清累计；单次断开不隔离。
            let mut h = RelayHealth::default();
            on_status_tick(&mut h, &url, true, true, false, t0);
            on_status_tick(&mut h, &url, true, false, true, t0 + s(1));
            assert_eq!(h.flap.get(&url).map(|(_, c)| *c), Some(1));
            on_status_tick(&mut h, &url, true, true, false, t0 + s(2));
            on_status_tick(&mut h, &url, true, true, false, t0 + s(2) + RELAY_CONNECTED_STABLE);
            assert!(!h.flap.contains_key(&url));
            assert!(!h.failing_since.contains_key(&url));
            assert_eq!(evaluate_relay(&mut h, &url, Some((false, None)), proxied, t0 + s(3), 1, false), None);

            // 120s 内两次短断开不隔离；第三次且 failing ≥15s 才计 flap。
            let mut h = RelayHealth::default();
            on_status_tick(&mut h, &url, true, true, false, t0);
            on_status_tick(&mut h, &url, true, false, true, t0 + s(1));
            on_status_tick(&mut h, &url, true, true, false, t0 + s(2));
            on_status_tick(&mut h, &url, true, false, true, t0 + s(3));
            on_status_tick(&mut h, &url, true, true, false, t0 + s(4));
            assert_eq!(h.flap.get(&url).map(|(_, c)| *c), Some(2));
            assert_eq!(evaluate_relay(&mut h, &url, Some((true, None)), proxied, t0 + s(4), 1, false), None);
            on_status_tick(&mut h, &url, true, false, true, t0 + s(16));
            assert_eq!(h.flap.get(&url).map(|(_, c)| *c), Some(3));
            on_status_tick(&mut h, &url, true, true, false, t0 + s(17));
            assert_eq!(evaluate_relay(&mut h, &url, Some((true, None)), proxied, t0 + s(17), 1, false), Some("flap"));

            // 主动降级/status 消失不计 flap 并清累计。
            let mut h = RelayHealth::default();
            on_status_tick(&mut h, &url, true, true, false, t0);
            on_status_tick(&mut h, &url, true, false, true, t0 + s(1));
            on_status_tick(&mut h, &url, false, false, false, t0 + s(2));
            assert!(!h.flap.contains_key(&url));
            assert!(!h.failing_since.contains_key(&url));

            // 窗口外的旧计数重置为本次 1 次。
            let mut h = RelayHealth::default();
            h.flap.insert(url.clone(), (t0, 2));
            h.connected_since.insert(url.clone(), t0 + s(130));
            h.failing_since.insert(url.clone(), t0 + s(130));
            on_status_tick(&mut h, &url, true, false, true, t0 + s(131));
            assert_eq!(h.flap.get(&url).map(|(_, c)| *c), Some(1));
        }
    }

    // covers: R289 F289-4, R292 F292-2, F292-4
    #[test]
    fn dns_failure_keeps_connected_and_isolates_unconnected_with_dns_reason() {
        let url_a: RelayUrl = "https://relay-a.example".parse().unwrap();
        let url_b: RelayUrl = "https://relay-b.example".parse().unwrap();
        let t0 = Instant::now();
        let mut h = RelayHealth::default();
        assert_eq!(evaluate_relay(&mut h, &url_a, Some((true, None)), false, t0, 1, false), None);
        assert_eq!(evaluate_relay(&mut h, &url_b, Some((true, None)), false, t0, 1, false), None);
        // A 已连接：连续 DNS/探测失败 60s 不隔离、不拆除现有连接；B 不受影响。
        for i in 1..=12u64 {
            let now = t0 + Duration::from_secs(i * 5);
            record_probe_result(&mut h, &url_a, false, None, now, false);
            assert_eq!(evaluate_relay(&mut h, &url_a, Some((true, None)), false, now, 1, false), None);
            record_probe_result(&mut h, &url_b, true, Some(20.0), now, false);
            assert_eq!(evaluate_relay(&mut h, &url_b, Some((true, None)), false, now, 1, false), None);
        }
        assert!(!h.quarantined.contains_key(&url_a));
        assert!(!h.quarantined.contains_key(&url_b));
        assert!(h.degraded.contains(&url_a));

        // A 本来未连接且 DNS 持续失败：3 次且满 15s 后隔离，原因显示 DNS，退避 2s 起。
        let mut h = RelayHealth::default();
        for (i, sec) in [1u64, 6, 14, 16].into_iter().enumerate() {
            let now = t0 + Duration::from_secs(sec);
            if i < 3 {
                record_probe_result(&mut h, &url_a, false, None, now, false);
            }
            let reason = evaluate_relay(&mut h, &url_a, Some((false, Some("DNS 解析失败"))), false, now, 1, false);
            if sec == 16 {
                assert_eq!(reason, Some("dns"));
                quarantine_candidate(&mut h, &url_a, "dns", Some("DNS 解析失败"), now);
            } else {
                assert_eq!(reason, None);
            }
        }
        assert_eq!(h.quarantined.get(&url_a).unwrap().1, Duration::from_secs(2));
        assert_eq!(h.events.len(), 1);
        assert!(h.events[0].detail.as_deref().unwrap().contains("DNS"));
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

    // covers: R288 F288-1, F288-3, R291 F291-1, F291-3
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

    // covers: R292 F292-4
    #[test]
    fn active_path_activity_skips_new_ping_until_idle() {
        let url: RelayUrl = "https://relay.example/".parse().unwrap();
        let mut baselines = HashMap::new();
        let t = Instant::now();
        let a = (1, url.clone());
        let b = (2, url.clone());
        assert_eq!(observe_path(&mut baselines, a.clone(), 1000, 1000, t), (false, false));
        assert_eq!(observe_path(&mut baselines, a.clone(), 1000, 1000, t + Duration::from_secs(10)), (false, false)); // idle
        assert_eq!(observe_path(&mut baselines, b.clone(), 9000, 9000, t), (false, false)); // other peer
        assert_eq!(observe_path(&mut baselines, a.clone(), 1000, 1010, t + Duration::from_secs(11)), (false, false));
        assert_eq!(observe_path(&mut baselines, a.clone(), 1000, 1020, t + Duration::from_secs(15)), (false, true));
        assert_eq!(observe_path(&mut baselines, b.clone(), 9001, 9000, t + Duration::from_secs(15)), (true, false));
        assert_eq!(observe_path(&mut baselines, a.clone(), 1000, 1020, t + Duration::from_secs(18)), (false, false)); // no new TX
        assert_eq!(observe_path(&mut baselines, a.clone(), 1, 1, t + Duration::from_secs(19)), (false, false)); // reset
        assert_eq!(observe_path(&mut baselines, a, 2, 1, t + Duration::from_secs(20)), (true, false));
        let now = Instant::now();
        assert!(skip_probe_while_active(true, Some(now - Duration::from_secs(29)), now));
        assert!(skip_probe_while_active(true, Some(now), now));
        assert!(!skip_probe_while_active(true, Some(now - Duration::from_secs(31)), now));
        assert!(!skip_probe_while_active(false, Some(now), now), "未连接候选不能被活动路径跳过检查");
        assert!(!skip_probe_while_active(true, None, now));
    }

}
