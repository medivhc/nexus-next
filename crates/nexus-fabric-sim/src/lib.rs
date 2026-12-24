//! 驱动：基于 turmoil 虚拟网络的仿真传输。
//!
//! 每条双向流是一条独立的虚拟 TCP 连接，开头由发起方写入自己的节点标识和协议。
//! 仿真里信任这个声明；真实传输里对端身份由握手的公钥保证。
//!
//! 地址提示就是虚拟主机名。和真实传输一样，节点只能拨通它拿到过提示的节点。
#![forbid(unsafe_code)]

use nexus_core_proto::{NodeId, PathKind};
use nexus_fabric::{Connection, Proto, Transport};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use turmoil::net::{TcpListener, TcpStream};

const PORT: u16 = 7000;

pub struct SimTransport {
    me: NodeId,
    host: String,
    hints: RefCell<HashMap<NodeId, String>>,
    /// 只发起连接的一方（浏览器）没有监听。
    listener: Option<TcpListener>,
    /// 最近连进来的节点（R133 的可达性通告只发布有实际连接背书的条目）。
    seen: RefCell<HashMap<NodeId, tokio::time::Instant>>,
}

/// 仿真里「当前有活跃连接」的窗口。
const SEEN_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

impl SimTransport {
    /// 必须在 turmoil 的主机上下文里调用，`host` 是本主机的名字。
    pub async fn bind(me: NodeId, host: &str) -> io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
        Ok(Self { me, host: host.to_string(), hints: RefCell::default(), listener: Some(listener), seen: RefCell::default() })
    }

    /// 绑定到指定端口（用于同一仿真主机上的多个可接收连接的节点，例如浏览器发布硬件能力）。
    pub async fn bind_port(me: NodeId, host: &str, port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port)).await?;
        Ok(Self { me, host: format!("{host}:{port}"), hints: RefCell::default(), listener: Some(listener), seen: RefCell::default() })
    }

    /// 只发起连接、不接受连接的一方，例如浏览器。同一台仿真主机上可以有任意多个。
    pub fn client(me: NodeId) -> Self {
        Self { me, host: String::new(), hints: RefCell::default(), listener: None, seen: RefCell::default() }
    }
}

pub enum SimConn {
    Outgoing { me: NodeId, remote: NodeId, host: String, proto: Proto },
    Incoming { remote: NodeId, stream: RefCell<Option<TcpStream>> },
}

fn proto_byte(p: Proto) -> u8 {
    match p {
        Proto::Rpc => 1,
        Proto::Join => 2,
        Proto::Web => 3,
    }
}

impl Transport for SimTransport {
    type Conn = SimConn;

    fn node_id(&self) -> NodeId {
        self.me
    }

    fn local_hint(&self) -> String {
        self.host.clone()
    }

    fn add_hint(&self, node: NodeId, hint: &str) {
        if node != self.me && !hint.is_empty() {
            self.hints.borrow_mut().insert(node, hint.to_string());
        }
    }

    async fn connect(&self, to: NodeId, proto: Proto) -> io::Result<SimConn> {
        let host = self.hints.borrow().get(&to).cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("不知道节点 {} 的地址", to.short()))
        })?;
        Ok(SimConn::Outgoing { me: self.me, remote: to, host, proto })
    }

    async fn accept(&self) -> io::Result<(SimConn, Proto)> {
        let Some(listener) = &self.listener else { return std::future::pending().await };
        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut head = [0u8; 33];
            if stream.read_exact(&mut head).await.is_err() {
                continue;
            }
            let proto = match head[32] {
                1 => Proto::Rpc,
                2 => Proto::Join,
                3 => Proto::Web,
                _ => continue,
            };
            let mut id = [0u8; 32];
            id.copy_from_slice(&head[..32]);
            self.seen.borrow_mut().insert(NodeId(id), tokio::time::Instant::now());
            let conn = SimConn::Incoming { remote: NodeId(id), stream: RefCell::new(Some(stream)) };
            return Ok((conn, proto));
        }
    }

    fn active_peers(&self) -> Vec<(NodeId, &'static str, Option<u32>)> {
        let now = tokio::time::Instant::now();
        let mut peers: Vec<_> = self
            .seen
            .borrow()
            .iter()
            .filter(|(_, at)| now.duration_since(**at) < SEEN_WINDOW)
            .map(|(n, _)| (*n, "direct", None))
            .collect();
        peers.sort_by_key(|p| p.0 .0);
        peers
    }

    /// 仿真里的中继/碰头服务探测：用 [`sim_discovery_set_offline`] 标成离线的地址探测失败，其余成功。
    async fn probe_relay(&self, url: &str, _probe_seeds: [[u8; 32]; 2]) -> nexus_fabric::EndpointProbe {
        sim_probe(url, "relay_forward")
    }

    async fn probe_rendezvous(&self, url: &str, _seed: [u8; 32]) -> nexus_fabric::EndpointProbe {
        sim_probe(url, "resolve")
    }

    async fn rendezvous_put(&self, seed: [u8; 32], data: Vec<u8>) -> io::Result<()> {
        let mut s = TcpStream::connect((turmoil::lookup(RENDEZVOUS_HOST), RENDEZVOUS_PORT)).await?;
        s.write_all(&[1]).await?;
        s.write_all(&seed).await?;
        s.write_all(&(data.len() as u32).to_be_bytes()).await?;
        s.write_all(&data).await?;
        let mut ok = [0u8; 1];
        s.read_exact(&mut ok).await?;
        Ok(())
    }

    async fn rendezvous_get(&self, seed: [u8; 32]) -> io::Result<Option<Vec<u8>>> {
        let mut s = TcpStream::connect((turmoil::lookup(RENDEZVOUS_HOST), RENDEZVOUS_PORT)).await?;
        s.write_all(&[2]).await?;
        s.write_all(&seed).await?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await?;
        let mut data = vec![0u8; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut data).await?;
        Ok((!data.is_empty()).then_some(data))
    }

    async fn discovery_publish_record(
        &self,
        provider_url: &str,
        record: &nexus_core_proto::enrollment::SignedNetworkRendezvousRecord,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<()> {
        sim_discovery_publish(provider_url, record, auth)
    }

    async fn discovery_resolve_record(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
    ) -> io::Result<Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>> {
        sim_discovery_resolve(provider_url, network_id)
    }

    async fn discovery_submit_request(
        &self,
        provider_url: &str,
        request: &nexus_core_proto::enrollment::SignedEnrollmentRequest,
    ) -> io::Result<bool> {
        sim_discovery_submit(provider_url, request)
    }

    async fn discovery_poll_requests(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<Vec<nexus_core_proto::enrollment::SignedEnrollmentRequest>> {
        sim_discovery_poll_requests(provider_url, network_id, auth)
    }

    async fn discovery_deliver_decision(
        &self,
        provider_url: &str,
        decision: &nexus_core_proto::enrollment::SignedEnrollmentDecision,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<()> {
        let delay_ms = sim_discovery_deliver_delay_ms(provider_url);
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        sim_discovery_deliver_decision(provider_url, decision, auth)
    }

    async fn discovery_poll_decision(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        request_id: nexus_core_proto::enrollment::RequestId,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<Option<nexus_core_proto::enrollment::SignedEnrollmentDecision>> {
        sim_discovery_poll_decision(provider_url, network_id, request_id, auth)
    }

    async fn push_post(&self, endpoint: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> io::Result<u16> {
        sim_push_post(endpoint, headers, body)
    }
}

#[derive(Default)]
struct SimDiscoveryBucket {
    record: Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>,
    requests: std::collections::BTreeMap<nexus_core_proto::enrollment::RequestId, nexus_core_proto::enrollment::SignedEnrollmentRequest>,
    decisions: std::collections::BTreeMap<nexus_core_proto::enrollment::RequestId, nexus_core_proto::enrollment::SignedEnrollmentDecision>,
}

#[derive(Default)]
struct SimDiscoveryProviderState {
    offline: bool,
    deliver_delay_ms: u64,
    networks: std::collections::BTreeMap<[u8; 32], SimDiscoveryBucket>,
}

thread_local! {
    static SIM_DISCOVERY_REGISTRY: RefCell<std::collections::BTreeMap<String, SimDiscoveryProviderState>> =
        const { RefCell::new(std::collections::BTreeMap::new()) };
}

/// 测试辅助：清空当前线程的仿真发现服务状态（每次仿真运行独立，避免并发测试串扰并保证 R26 确定性）。
pub fn sim_discovery_reset() {
    SIM_DISCOVERY_REGISTRY.with(|reg| reg.borrow_mut().clear());
}

/// 测试辅助：模拟某个发现服务提供方不可用或恢复。
pub fn sim_discovery_set_offline(provider_url: &str, offline: bool) {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        reg.borrow_mut().entry(key).or_default().offline = offline;
    });
}

/// 测试辅助：让裁决投递在返回前等待 `delay_ms`（仿真时间），用于观察 `connecting` 阶段与重复启动复用。
pub fn sim_discovery_set_deliver_delay_ms(provider_url: &str, delay_ms: u64) {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        reg.borrow_mut().entry(key).or_default().deliver_delay_ms = delay_ms;
    });
}

fn sim_discovery_deliver_delay_ms(provider_url: &str) -> u64 {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        reg.borrow().get(&key).map(|state| state.deliver_delay_ms).unwrap_or(0)
    })
}

fn sim_probe(url: &str, last: &str) -> nexus_fabric::EndpointProbe {
    let key = sim_provider_key(url);
    let offline = SIM_DISCOVERY_REGISTRY.with(|reg| reg.borrow().get(&key).map(|p| p.offline).unwrap_or(false));
    let step = nexus_wire::connectivity::ProbeStep {
        name: last.to_string(),
        ok: !offline,
        elapsed_ms: Some(1),
        detail: if offline { "仿真：服务离线".into() } else { "仿真".into() },
    };
    nexus_fabric::EndpointProbe { ok: !offline, steps: vec![step], rtt_ms: (!offline).then_some(1) }
}

fn sim_provider_key(url: &str) -> String {
    nexus_core_proto::enrollment::discovery_url_with_pin(url, None)
}

fn sim_discovery_publish(
    provider_url: &str,
    record: &nexus_core_proto::enrollment::SignedNetworkRendezvousRecord,
    auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
) -> io::Result<()> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let mut reg = reg.borrow_mut();
        let state = reg.entry(key).or_default();
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        let path = format!("/v1/networks/{}/record", NodeId(record.record.network_id.0));
        auth.verify(&record.record.network_id, &record.record.network_id, "PUT", &path, auth.payload.timestamp)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        record.verify(&record.record.network_id).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        state.networks.entry(record.record.network_id.0).or_default().record = Some(record.clone());
        Ok(())
    })
}

fn sim_discovery_resolve(
    provider_url: &str,
    network_id: nexus_core_proto::PublicKey,
) -> io::Result<Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let reg = reg.borrow();
        let Some(state) = reg.get(&key) else { return Ok(None) };
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        Ok(state.networks.get(&network_id.0).and_then(|b| b.record.clone()))
    })
}

fn sim_discovery_submit(
    provider_url: &str,
    request: &nexus_core_proto::enrollment::SignedEnrollmentRequest,
) -> io::Result<bool> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let mut reg = reg.borrow_mut();
        let state = reg.entry(key).or_default();
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        request
            .verify(&request.request.network_id, request.request.created_at)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let bucket = state.networks.entry(request.request.network_id.0).or_default();
        if let Some(existing) = bucket.requests.get(&request.request.request_id) {
            if existing.request.device_id != request.request.device_id {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "request id belongs to another device"));
            }
            return Ok(false);
        }
        bucket.requests.insert(request.request.request_id, request.clone());
        Ok(true)
    })
}

fn sim_discovery_poll_requests(
    provider_url: &str,
    network_id: nexus_core_proto::PublicKey,
    auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
) -> io::Result<Vec<nexus_core_proto::enrollment::SignedEnrollmentRequest>> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let reg = reg.borrow();
        let Some(state) = reg.get(&key) else { return Ok(Vec::new()) };
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        let path = format!("/v1/networks/{}/requests", NodeId(network_id.0));
        auth.verify(&network_id, &network_id, "GET", &path, auth.payload.timestamp)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        Ok(state
            .networks
            .get(&network_id.0)
            .map(|b| {
                b.requests
                    .iter()
                    .filter(|(id, _)| !b.decisions.contains_key(id))
                    .map(|(_, r)| r.clone())
                    .collect()
            })
            .unwrap_or_default())
    })
}

fn sim_discovery_deliver_decision(
    provider_url: &str,
    decision: &nexus_core_proto::enrollment::SignedEnrollmentDecision,
    auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
) -> io::Result<()> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let mut reg = reg.borrow_mut();
        let state = reg.entry(key).or_default();
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        let net = decision.decision.network_id;
        let req_id = decision.decision.request_id;
        let path = format!("/v1/networks/{}/requests/{}/decision", NodeId(net.0), req_id);
        auth.verify(&net, &net, "POST", &path, auth.payload.timestamp)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        decision
            .verify(&net, &req_id, &decision.decision.device_id, decision.decision.decided_at)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        state.networks.entry(net.0).or_default().decisions.insert(req_id, decision.clone());
        Ok(())
    })
}

fn sim_discovery_poll_decision(
    provider_url: &str,
    network_id: nexus_core_proto::PublicKey,
    request_id: nexus_core_proto::enrollment::RequestId,
    auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
) -> io::Result<Option<nexus_core_proto::enrollment::SignedEnrollmentDecision>> {
    let key = sim_provider_key(provider_url);
    SIM_DISCOVERY_REGISTRY.with(|reg| {
        let reg = reg.borrow();
        let unknown_request = || io::Error::new(io::ErrorKind::NotFound, "发现服务尚未收到入网申请");
        let state = reg.get(&key).ok_or_else(unknown_request)?;
        if state.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "发现服务不可用（仿真故障注入）"));
        }
        let bucket = state.networks.get(&network_id.0).ok_or_else(unknown_request)?;
        let expected_dev = bucket
            .requests
            .get(&request_id)
            .map(|r| r.request.device_id.public_key())
            .or_else(|| bucket.decisions.get(&request_id).map(|d| d.decision.device_id.public_key()));
        let dev_pk = expected_dev.ok_or_else(unknown_request)?;
        let path = format!("/v1/networks/{}/requests/{}/decision", NodeId(network_id.0), request_id);
        auth.verify(&dev_pk, &network_id, "GET", &path, auth.payload.timestamp)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        Ok(bucket.decisions.get(&request_id).cloned())
    })
}

/// 仿真里的碰头服务所在的虚拟主机。
pub const RENDEZVOUS_HOST: &str = "rendezvous";
const RENDEZVOUS_PORT: u16 = 7001;

/// 仿真的碰头服务：按种子存最新的一段数据。在名为 [`RENDEZVOUS_HOST`] 的 turmoil 主机里运行。
pub async fn serve_rendezvous() -> io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", RENDEZVOUS_PORT)).await?;
    let store: std::rc::Rc<RefCell<HashMap<[u8; 32], Vec<u8>>>> = Default::default();
    loop {
        let (mut s, _) = listener.accept().await?;
        let store = store.clone();
        tokio::task::spawn_local(async move {
            let mut head = [0u8; 33];
            if s.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&head[1..]);
            match head[0] {
                1 => {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut data = vec![0u8; u32::from_be_bytes(len) as usize];
                    if s.read_exact(&mut data).await.is_err() {
                        return;
                    }
                    store.borrow_mut().insert(seed, data);
                    let _ = s.write_all(&[1]).await;
                }
                2 => {
                    let data = store.borrow().get(&seed).cloned().unwrap_or_default();
                    let _ = s.write_all(&(data.len() as u32).to_be_bytes()).await;
                    let _ = s.write_all(&data).await;
                }
                _ => {}
            }
        });
    }
}

impl Connection for SimConn {
    type Stream = TcpStream;

    fn remote(&self) -> NodeId {
        match self {
            SimConn::Outgoing { remote, .. } | SimConn::Incoming { remote, .. } => *remote,
        }
    }

    fn path_kind(&self) -> Option<PathKind> {
        Some(PathKind::Direct)
    }

    async fn open_bi(&self) -> io::Result<TcpStream> {
        match self {
            SimConn::Outgoing { me, host, proto, .. } => {
                let mut s = {
                    let (h, p) = match host.rsplit_once(':') {
                        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(PORT)),
                        None => (host.as_str(), PORT),
                    };
                    TcpStream::connect((turmoil::lookup(h), p)).await?
                };
                let mut head = [0u8; 33];
                head[..32].copy_from_slice(&me.0);
                head[32] = proto_byte(*proto);
                s.write_all(&head).await?;
                Ok(s)
            }
            SimConn::Incoming { .. } => {
                Err(io::Error::new(io::ErrorKind::Unsupported, "仿真传输只支持由发起方开流"))
            }
        }
    }

    async fn accept_bi(&self) -> io::Result<Option<TcpStream>> {
        match self {
            SimConn::Incoming { stream, .. } => Ok(stream.borrow_mut().take()),
            SimConn::Outgoing { .. } => Ok(None),
        }
    }
}

/// 仿真里的推送中继（R136）：每个推送地址记下收到的内容；可设成离线或回应指定的状态码。
#[derive(Default)]
struct SimPushEndpoint {
    offline: bool,
    status: Option<u16>,
    received: Vec<Vec<u8>>,
    /// 与 `received` 一一对应：另加的请求头（R173 网页推送的加密与 VAPID 头）。
    headers: Vec<Vec<(String, String)>>,
}

thread_local! {
    static SIM_PUSH: RefCell<std::collections::BTreeMap<String, SimPushEndpoint>> =
        const { RefCell::new(std::collections::BTreeMap::new()) };
}

fn sim_push_post(endpoint: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> io::Result<u16> {
    SIM_PUSH.with(|reg| {
        let mut reg = reg.borrow_mut();
        let e = reg.entry(endpoint.to_string()).or_default();
        if e.offline {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "仿真：推送中继离线"));
        }
        let status = e.status.unwrap_or(201);
        if (200..300).contains(&status) {
            e.received.push(body);
            e.headers.push(headers);
        }
        Ok(status)
    })
}

/// 测试辅助：清空当前线程的仿真推送中继。
pub fn sim_push_reset() {
    SIM_PUSH.with(|reg| reg.borrow_mut().clear());
}

/// 测试辅助：让某个推送地址离线（连不上），或恢复。
pub fn sim_push_set_offline(endpoint: &str, offline: bool) {
    SIM_PUSH.with(|reg| reg.borrow_mut().entry(endpoint.to_string()).or_default().offline = offline);
}

/// 测试辅助：让某个推送地址回应指定的 HTTP 状态（`None` 为默认的 201）。
pub fn sim_push_set_status(endpoint: &str, status: Option<u16>) {
    SIM_PUSH.with(|reg| reg.borrow_mut().entry(endpoint.to_string()).or_default().status = status);
}

/// 测试辅助：某个推送地址成功收到的各条推送另加的请求头（与 [`sim_push_received`] 一一对应）。
pub fn sim_push_received_headers(endpoint: &str) -> Vec<Vec<(String, String)>> {
    SIM_PUSH.with(|reg| reg.borrow().get(endpoint).map(|e| e.headers.clone()).unwrap_or_default())
}

/// 测试辅助：某个推送地址成功收到的内容。
pub fn sim_push_received(endpoint: &str) -> Vec<Vec<u8>> {
    SIM_PUSH.with(|reg| reg.borrow().get(endpoint).map(|e| e.received.clone()).unwrap_or_default())
}
