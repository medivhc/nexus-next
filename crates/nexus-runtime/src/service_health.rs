//! R119: bounded, explicitly authorized checks of published services.
use crate::{err, internal, load, save, Connection, Device, Node, NodeId, OpenError, System, Timestamp, Transport};
use nexus_fabric::write_response;
use nexus_wire::{
    AgentCredential, ErrorCode, Request, Response, ServiceHealth, ServiceHealthCheck, ServiceHealthError as Failure,
    ServiceHealthState, ServiceProbeType, WireError,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Instant};

const CHECKS_KEY: &str = "service-health-checks";
const SAMPLE_TTL_MS: u64 = 300_000;
const PROBE_WINDOW_MS: u64 = 60_000;
const SERVICE_INTERVAL_MS: u64 = 2_000;
const MAX_CACHE: usize = 128;
const MAX_IN_FLIGHT: usize = 4;
const MAX_PROBES: usize = 24;
const MAX_METERED_PROBES: usize = 6;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_UDP_PAYLOAD: usize = 256;
const MAX_HTTP_HEAD: usize = 16 * 1024;

type SampleKey = (NodeId, String);

pub(super) struct HealthState {
    checks: RefCell<BTreeMap<String, ServiceHealthCheck>>,
    samples: RefCell<VecDeque<(SampleKey, ServiceHealth)>>,
    requests: RefCell<VecDeque<(String, Timestamp)>>,
    in_flight: Cell<usize>,
}

impl HealthState {
    pub(super) fn load<S: System>(system: &S) -> io::Result<Self> {
        Ok(Self {
            checks: RefCell::new(load(system, CHECKS_KEY)?.unwrap_or_default()),
            samples: RefCell::default(),
            requests: RefCell::default(),
            in_flight: Cell::default(),
        })
    }

    fn set<S: System>(&self, system: &S, name: &str, check: Option<ServiceHealthCheck>) -> io::Result<()> {
        let mut next = self.checks.borrow().clone();
        match check {
            Some(check) => {
                next.insert(name.to_string(), check);
            }
            None if next.remove(name).is_none() => return Ok(()),
            None => {}
        }
        save(system, CHECKS_KEY, &next)?;
        *self.checks.borrow_mut() = next;
        Ok(())
    }

    fn acquire(&self, service: &str, now: Timestamp, metered: bool) -> Option<ProbeSlot<'_>> {
        let mut requests = self.requests.borrow_mut();
        requests.retain(|(_, at)| now.millis_since(*at) < PROBE_WINDOW_MS);
        let budget = if metered { MAX_METERED_PROBES } else { MAX_PROBES };
        if self.in_flight.get() >= MAX_IN_FLIGHT
            || requests.len() >= budget
            || requests.iter().any(|(name, at)| name == service && now.millis_since(*at) < SERVICE_INTERVAL_MS)
        {
            return None;
        }
        requests.push_back((service.to_string(), now));
        self.in_flight.set(self.in_flight.get() + 1);
        Some(ProbeSlot(&self.in_flight))
    }

    fn record(&self, key: SampleKey, report: &ServiceHealth) {
        if report.state != ServiceHealthState::Observed {
            return;
        }
        let mut samples = self.samples.borrow_mut();
        samples.retain(|(k, _)| k != &key);
        if samples.len() == MAX_CACHE {
            samples.pop_front();
        }
        samples.push_back((key, report.clone()));
    }

    fn latest(&self, node: NodeId, mut report: ServiceHealth, now: Timestamp) -> ServiceHealth {
        let samples = self.samples.borrow();
        let Some((_, old)) = samples.iter().find(|((id, name), _)| *id == node && *name == report.service) else {
            return report;
        };
        if old.protocol != report.protocol || old.probe_type != report.probe_type {
            return report;
        }
        if old.observed_at.is_some_and(|at| now.millis_since(at) < SAMPLE_TTL_MS) {
            return old.clone();
        }
        report.state = ServiceHealthState::Stale;
        report.observed_at = old.observed_at;
        report.source = old.source.clone();
        report
    }

    fn forget(&self, node: NodeId, name: &str) {
        self.samples.borrow_mut().retain(|((id, service), _)| *id != node || service != name);
    }
}

struct ProbeSlot<'a>(&'a Cell<usize>);

impl Drop for ProbeSlot<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

struct Endpoint {
    addr: SocketAddr,
    check: Option<ServiceHealthCheck>,
    report: ServiceHealth,
}

enum Probe<Tcp> {
    Complete(ServiceHealth),
    Http { report: ServiceHealth, conn: Tcp, path: String },
}

fn unknown(device: &str, service: &str, source: &str) -> ServiceHealth {
    ServiceHealth {
        device: device.to_string(), service: service.to_string(), source: source.to_string(),
        protocol: None, probe_type: None, reachable: None, connect_ms: None, ttfb_ms: None,
        total_ms: None, http_status: None, observed_at: None, state: ServiceHealthState::Unknown, error: None,
    }
}

fn observed(report: &mut ServiceHealth, now: Timestamp, reachable: Option<bool>, error: Option<Failure>) {
    report.observed_at = Some(now);
    report.state = ServiceHealthState::Observed;
    report.reachable = reachable;
    report.error = error;
}

fn valid_health_path(path: &str) -> bool {
    !path.starts_with("//")
        && path.starts_with('/')
        && path.len() <= 512
        && path.bytes().all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

async fn http_head<St: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut St, host: &str, path: &str,
) -> Result<(u16, u64, u64), Failure> {
    let start = Instant::now();
    timeout(RESPONSE_TIMEOUT, async {
        let request = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|_| Failure::InvalidResponse)?;
        stream.flush().await.map_err(|_| Failure::InvalidResponse)?;
        let mut head = Vec::new();
        let mut buf = [0u8; 512];
        let mut ttfb = None;
        while head.len() < MAX_HTTP_HEAD {
            let limit = buf.len().min(MAX_HTTP_HEAD - head.len());
            let count = stream.read(&mut buf[..limit]).await.map_err(|_| Failure::InvalidResponse)?;
            if count == 0 {
                break;
            }
            let ttfb = *ttfb.get_or_insert_with(|| elapsed_ms(start));
            head.extend_from_slice(&buf[..count]);
            if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                let status_line = head[..end].split(|b| *b == b'\n').next().unwrap_or_default();
                let mut parts = status_line.split(|b| *b == b' ');
                let version = parts.next().unwrap_or_default();
                let code = parts.next().unwrap_or_default();
                if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") || code.len() != 3 {
                    break;
                }
                let status = std::str::from_utf8(code).ok().and_then(|s| s.parse::<u16>().ok());
                if let Some(status) = status.filter(|c| (200..=599).contains(c)) {
                    return Ok((status, ttfb, elapsed_ms(start)));
                }
                break;
            }
        }
        Err(Failure::InvalidResponse)
    })
    .await
    .map_err(|_| Failure::ResponseTimeout)?
}

impl<T: Transport, S: System> Node<T, S> {
    pub(super) fn health_configure(&self, name: &str, check: Option<ServiceHealthCheck>) -> Result<(), WireError> {
        let protocol = self.services.borrow().iter().find(|s| s.name == name).map(|s| s.proto.clone())
            .ok_or_else(|| err(ErrorCode::NotFound, "没有发布这个服务"))?;
        let valid = match &check {
            Some(ServiceHealthCheck::HttpHead { path }) => protocol == "http" && valid_health_path(path),
            Some(ServiceHealthCheck::UdpExchange { request, expected }) => protocol == "udp"
                && (1..=MAX_UDP_PAYLOAD).contains(&request.len()) && (1..=MAX_UDP_PAYLOAD).contains(&expected.len()),
            None => true,
        };
        if !valid {
            return Err(err(ErrorCode::InvalidInput, "HTTP 检查需要本站路径（如 /health）；UDP 检查收发各需要 1–256 字节，且检查类型须匹配发布协议"));
        }
        self.service_health.set(&self.system, name, check).map_err(internal)?;
        self.service_health.forget(self.me(), name);
        Ok(())
    }

    fn health_endpoint(&self, name: &str) -> Result<Endpoint, WireError> {
        let device = self.my_name()?;
        let services = self.services.borrow();
        let published = services.iter().find(|s| s.name == name).ok_or_else(|| err(ErrorCode::NotFound, "没有发布这个服务"))?;
        let check = self.service_health.checks.borrow().get(name).cloned();
        let probe_type = match (&check, published.proto.as_str()) {
            (Some(ServiceHealthCheck::HttpHead { .. }), "http") => Some(ServiceProbeType::HttpHead),
            (Some(ServiceHealthCheck::UdpExchange { .. }), "udp") => Some(ServiceProbeType::UdpExchange),
            (_, "udp") => None,
            _ => Some(ServiceProbeType::TcpConnect),
        };
        let mut report = unknown(&device, name, &device);
        report.protocol = Some(published.proto.clone());
        report.probe_type = probe_type;
        if probe_type.is_none() {
            report.error = Some(Failure::CheckUnconfigured);
        }
        Ok(Endpoint { addr: published.addr, check, report })
    }

    pub(super) fn publisher_health(&self, name: &str) -> Result<ServiceHealth, WireError> {
        let endpoint = self.health_endpoint(name)?;
        Ok(self.service_health.latest(self.me(), endpoint.report, self.system.now()))
    }

    fn publisher_probe_slot(&self, name: &str, peer: NodeId) -> Option<ProbeSlot<'_>> {
        let paths = self.transport.paths(peer);
        let metered = paths.iter().any(|p| p.metered);
        self.service_health.acquire(name, self.system.now(), metered)
    }

    async fn prepare_probe(&self, endpoint: Endpoint) -> Probe<S::Tcp> {
        let Endpoint { addr, check, mut report } = endpoint;
        if report.probe_type.is_none() {
            return Probe::Complete(report);
        }
        let start = Instant::now();
        if let Some(ServiceHealthCheck::UdpExchange { request, expected }) = check {
            let result = timeout(RESPONSE_TIMEOUT, async {
                let socket = self.system.udp_connect(addr).await.map_err(|_| Failure::ServiceRefused)?;
                socket.send(&request).await.map_err(|_| Failure::ServiceRefused)?;
                let mut reply = [0; MAX_UDP_PAYLOAD + 1];
                let count = socket.recv(&mut reply).await.map_err(|_| Failure::ServiceRefused)?;
                if reply[..count] != expected {
                    return Err(Failure::ReplyMismatch);
                }
                Ok(())
            }).await.unwrap_or(Err(Failure::ResponseTimeout));
            let reachable = match result {
                Ok(()) => Some(true),
                Err(Failure::ResponseTimeout) => None,
                Err(_) => Some(false),
            };
            if result.is_ok() {
                report.total_ms = Some(elapsed_ms(start));
            }
            observed(&mut report, self.system.now(), reachable, result.err());
            return Probe::Complete(report);
        }

        let conn = match timeout(CONNECT_TIMEOUT, self.system.tcp_connect(addr)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(_)) => {
                observed(&mut report, self.system.now(), Some(false), Some(Failure::ServiceRefused));
                return Probe::Complete(report);
            }
            Err(_) => {
                observed(&mut report, self.system.now(), None, Some(Failure::ConnectTimeout));
                return Probe::Complete(report);
            }
        };
        report.connect_ms = Some(elapsed_ms(start));
        if let Some(ServiceHealthCheck::HttpHead { path }) = check {
            return Probe::Http { report, conn, path };
        }
        observed(&mut report, self.system.now(), Some(true), None);
        Probe::Complete(report)
    }

    async fn finish_http<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut St, report: &mut ServiceHealth, path: &str) {
        if !valid_health_path(path) {
            observed(report, self.system.now(), None, Some(Failure::InvalidResponse));
            return;
        }
        let host = format!("{}.{}.internal", report.service, report.device);
        match http_head(stream, &host, path).await {
            Ok((status, ttfb, total)) => {
                report.http_status = Some(status);
                report.ttfb_ms = Some(ttfb);
                report.total_ms = Some(total);
                let healthy = (200..300).contains(&status);
                observed(report, self.system.now(), Some(healthy), (!healthy).then_some(Failure::HttpStatus));
            }
            Err(e) => observed(report, self.system.now(), None, Some(e)),
        }
    }

    pub(super) async fn serve_health<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, peer: NodeId, name: &str) {
        let endpoint = match self.health_endpoint(name) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                let _ = write_response(&mut stream, &Response::Error(e)).await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        let Some(_slot) = self.publisher_probe_slot(name, peer) else {
            let mut report = endpoint.report;
            report.error = Some(Failure::RateLimited);
            let _ = write_response(&mut stream, &Response::ServiceHealth(report)).await;
            let _ = stream.shutdown().await;
            return;
        };
        let response = match self.prepare_probe(endpoint).await {
            Probe::Complete(report) => Response::ServiceHealth(report),
            Probe::Http { mut conn, mut report, path } => {
                // A remote probe observes the full outgoing Nexus path. The publisher never labels
                // this target-local open as a caller-side result.
                report.connect_ms = None;
                let response = Response::ServiceHealthStarted { report, http_path: Some(path) };
                if write_response(&mut stream, &response).await.is_ok() {
                    let _ = timeout(RESPONSE_TIMEOUT, tokio::io::copy_bidirectional(&mut stream, &mut conn)).await;
                }
                let _ = stream.shutdown().await;
                return;
            }
        };
        let _ = write_response(&mut stream, &response).await;
        let _ = stream.shutdown().await;
    }

    pub(super) async fn ctl_service_health(
        &self, node: &str, name: &str, probe: bool, agent: Option<&AgentCredential>,
    ) -> Result<ServiceHealth, WireError> {
        let device = self.resolve_for(node, agent)?;
        let body = Request::SvcHealth { name: name.to_string(), probe };
        crate::required_action(&body, &device.name)?;
        let report = if device.node_id == self.me() {
            self.authorize_local_wait(agent, &body).await?;
            if !probe {
                return self.publisher_health(name);
            }
            let endpoint = self.health_endpoint(name)?;
            let Some(_slot) = self.publisher_probe_slot(name, self.me()) else {
                let mut report = endpoint.report;
                report.error = Some(Failure::RateLimited);
                return Ok(report);
            };
            match self.prepare_probe(endpoint).await {
                Probe::Complete(report) => report,
                Probe::Http { mut conn, mut report, path } => {
                    self.finish_http(&mut conn, &mut report, &path).await;
                    report
                }
            }
        } else {
            return self.remote_health(&device, name, body, probe, agent).await;
        };
        self.service_health.record((device.node_id, name.to_string()), &report);
        Ok(report)
    }

    async fn remote_health(
        &self, device: &Device, name: &str, body: Request, probe: bool, agent: Option<&AgentCredential>,
    ) -> Result<ServiceHealth, WireError> {
        let start = Instant::now();
        let mut requested = crate::with_ctl_reason(&body, agent).unwrap_or_else(|| body.clone());
        let mut pushed = false;
        let (response, mut stream) = loop {
            match self.open_stream_reply(device, requested.clone(), agent).await {
                Ok((Response::Error(e), _)) if e.code == ErrorCode::StaleRoster && !pushed => {
                    let _ = timeout(crate::REQUEST_TIMEOUT, self.push_roster(device.node_id)).await;
                    pushed = true;
                }
                Ok((Response::Error(e), _)) if e.code == ErrorCode::UnsupportedVersion && requested != body => {
                    requested = body.clone();
                }
                Ok((Response::Error(e), _)) => return Err(e),
                Ok(opened) => break opened,
                Err(OpenError::Remote(e)) => return Err(e),
                Err(OpenError::StaleRoster) => return Err(internal("对方的名册较旧")),
                Err(OpenError::Io(e)) => {
                    let mut report = unknown(&device.name, name, &self.name());
                    report.error = Some(if e.kind() == io::ErrorKind::TimedOut { Failure::ConnectTimeout } else { Failure::NodeUnreachable });
                    return Ok(report);
                }
            }
        };
        let connected_ms = elapsed_ms(start);
        let _ = stream.flush().await;
        let mut report = match response {
            Response::ServiceHealth(report) if !probe => {
                return Ok(self.service_health.latest(device.node_id, report, self.system.now()));
            }
            Response::ServiceHealth(mut report) => {
                if report.connect_ms.is_some() {
                    report.connect_ms = Some(connected_ms);
                }
                if report.probe_type == Some(ServiceProbeType::UdpExchange) && report.total_ms.is_some() {
                    report.total_ms = Some(connected_ms);
                }
                report
            }
            Response::ServiceHealthStarted { mut report, http_path: Some(path) } if probe => {
                report.connect_ms = Some(connected_ms);
                self.finish_http(&mut stream, &mut report, &path).await;
                report
            }
            _ => return Err(internal("对方的服务检查回应无法理解")),
        };
        let _ = timeout(RESPONSE_TIMEOUT, stream.shutdown()).await;
        report.source = self.name();
        if report.observed_at.is_some() {
            report.observed_at = Some(self.system.now());
        }
        self.service_health.record((device.node_id, name.to_string()), &report);
        Ok(report)
    }
}
