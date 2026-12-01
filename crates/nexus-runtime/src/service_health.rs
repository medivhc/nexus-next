//! R119: bounded, explicitly authorized checks of published services.
use crate::{err, internal, load, save, Device, Node, NodeId, OpenError, System, Timestamp, Transport};
use nexus_fabric::{read_msg, write_msg, write_response};
use nexus_wire::{
    AgentCredential, ErrorCode, Request, Response, ServiceHealth, ServiceHealthCheck, ServiceHealthError as Failure,
    ServiceHealthEvent, ServiceHealthState, ServiceProbeType, WireError,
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
const PUBLISHER_PROBE_TIMEOUT: Duration = Duration::from_secs(11);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_UDP_PAYLOAD: usize = 256;
const MAX_HTTP_HEAD: usize = 16 * 1024;

type SampleKey = (NodeId, String);

#[derive(Default)]
pub(super) struct HealthState {
    checks: RefCell<BTreeMap<String, ServiceHealthCheck>>,
    revisions: RefCell<BTreeMap<String, [u8; 16]>>,
    samples: RefCell<VecDeque<(SampleKey, ServiceHealth)>>,
    requests: RefCell<VecDeque<(String, Timestamp)>>,
    in_flight: Cell<usize>,
}

impl HealthState {
    pub(super) fn load<S: System>(system: &S) -> io::Result<Self> {
        Ok(Self {
            checks: RefCell::new(load(system, CHECKS_KEY)?.unwrap_or_default()),
            ..Self::default()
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

    fn revision<S: System>(&self, system: &S, name: &str) -> [u8; 16] {
        *self.revisions.borrow_mut().entry(name.to_string()).or_insert_with(|| {
            let mut revision = [0; 16];
            system.random(&mut revision);
            revision
        })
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
        if old.revision != report.revision || old.protocol != report.protocol || old.probe_type != report.probe_type {
            return report;
        }
        if old.observed_at.is_some_and(|at| now.millis_since(at) < SAMPLE_TTL_MS) {
            return old.clone();
        }
        if report.state == ServiceHealthState::Observed {
            return report;
        }
        report.state = ServiceHealthState::Stale;
        report.observed_at = old.observed_at;
        report.source = old.source.clone();
        report
    }

    fn forget(&self, node: NodeId, name: &str) {
        self.revisions.borrow_mut().remove(name);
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
        total_ms: None, http_status: None, observed_at: None, state: ServiceHealthState::Unknown, error: None, revision: None,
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

async fn http_head<St: AsyncRead + AsyncWrite + Unpin, W: AsyncWrite + Unpin>(
    stream: &mut St, host: &str, path: &str, mut notify: Option<&mut W>,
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
            if ttfb.is_none() {
                ttfb = Some(elapsed_ms(start));
                if let Some(out) = notify.take() {
                    write_msg(out, &ServiceHealthEvent::FirstByte).await.map_err(|_| Failure::InvalidResponse)?;
                }
            }

            head.extend_from_slice(&buf[..count]);
            if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                let status_line = head[..end].split(|b| *b == b'\r').next().unwrap_or_default();
                let mut parts = status_line.split(|b| *b == b' ');
                let version = parts.next().unwrap_or_default();
                let code = parts.next().unwrap_or_default();
                if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") || code.len() != 3 {
                    break;
                }
                let status = std::str::from_utf8(code).ok().and_then(|s| s.parse::<u16>().ok());
                if let Some(status) = status.filter(|c| (200..=599).contains(c)) {
                    return Ok((status, ttfb.expect("读取到了 HTTP 响应头"), elapsed_ms(start)));
                }
                break;
            }
        }
        Err(Failure::InvalidResponse)
    })
    .await
    .map_err(|_| Failure::ResponseTimeout)?
}

fn service_connection_error(error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        Failure::ServiceRefused
    } else {
        Failure::ServiceUnreachable
    }
}

fn health_host(report: &ServiceHealth) -> String {
    format!("{}.{}.internal", report.service, report.device)
}

async fn measure_remote_http<St: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut St,
) -> Result<(u16, u64, u64), Failure> {
    let start = Instant::now();
    timeout(RESPONSE_TIMEOUT + CONNECT_TIMEOUT, async {
        stream.write_all(&[1]).await.map_err(|_| Failure::InvalidResponse)?;
        stream.flush().await.map_err(|_| Failure::InvalidResponse)?;
        match read_msg::<_, ServiceHealthEvent>(stream).await.map_err(|_| Failure::InvalidResponse)? {
            ServiceHealthEvent::Finished(result) => {
                // A successfully parsed response necessarily produced a first-byte event.
                Err(result.err().unwrap_or(Failure::InvalidResponse))
            }
            ServiceHealthEvent::FirstByte => {
                let ttfb = elapsed_ms(start);
                match read_msg::<_, ServiceHealthEvent>(stream).await.map_err(|_| Failure::InvalidResponse)? {
                    ServiceHealthEvent::Finished(result) => result.map(|status| (status, ttfb, elapsed_ms(start))),
                    ServiceHealthEvent::FirstByte => Err(Failure::InvalidResponse),
                }
            }
        }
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
        report.revision = Some(self.service_health.revision(&self.system, name));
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

    fn health_on_metered_path(&self, peer: NodeId) -> bool {
        self.transport.paths(peer).iter().any(|path| path.metered)
    }

    fn publisher_probe_slot(&self, endpoint: &Endpoint, peer: NodeId) -> Option<ProbeSlot<'_>> {
        endpoint.report.probe_type?;
        self.service_health.acquire(&endpoint.report.service, self.system.now(), self.health_on_metered_path(peer))
    }

    fn record_publisher_sample(&self, report: &ServiceHealth) {
        // A cancellation or publish edit may have changed the revision while the probe
        // was waiting on IO. Keep samples from the current publication only.
        let revision = self.service_health.revisions.borrow().get(&report.service).copied();
        if revision == report.revision {
            self.service_health.record((self.me(), report.service.clone()), report);
        }
    }

    async fn prepare_probe(&self, endpoint: Endpoint) -> Probe<S::Tcp> {
        let Endpoint { addr, check, mut report } = endpoint;
        if report.probe_type.is_none() {
            return Probe::Complete(report);
        }
        let start = Instant::now();
        if let Some(ServiceHealthCheck::UdpExchange { request, expected }) = check {
            let result = timeout(RESPONSE_TIMEOUT, async {
                let socket = self.system.udp_connect(addr).await.map_err(service_connection_error)?;
                socket.send(&request).await.map_err(service_connection_error)?;
                let mut reply = [0; MAX_UDP_PAYLOAD + 1];
                let count = socket.recv(&mut reply).await.map_err(service_connection_error)?;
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
            Ok(Err(e)) => {
                observed(&mut report, self.system.now(), Some(false), Some(service_connection_error(e)));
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

    fn apply_http(&self, report: &mut ServiceHealth, result: Result<(u16, u64, u64), Failure>) {
        match result {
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

    async fn serve_health_http<St: AsyncRead + AsyncWrite + Unpin>(
        &self, mut stream: St, mut conn: S::Tcp, mut report: ServiceHealth, path: &str,
    ) {
        // The publisher issues the registered request and forwards only timing events and the
        // status code. The caller cannot set headers, a request body, or another destination.
        let ready = Response::ServiceHealthStarted(report.clone());
        if write_response(&mut stream, &ready).await.is_err() {
            return;
        }
        let mut start = [0];
        if !matches!(timeout(CONNECT_TIMEOUT, stream.read_exact(&mut start)).await, Ok(Ok(_))) || start != [1] {
            return;
        }
        let host = health_host(&report);
        let result = http_head(&mut conn, &host, path, Some(&mut stream)).await;
        self.apply_http(&mut report, result);
        self.record_publisher_sample(&report);
        let _ = write_msg(&mut stream, &ServiceHealthEvent::Finished(result.map(|(status, _, _)| status))).await;
        let _ = stream.shutdown().await;
    }

    pub(super) async fn serve_health<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: St, peer: NodeId, name: &str) {
        let _ = timeout(PUBLISHER_PROBE_TIMEOUT, self.serve_health_inner(stream, peer, name)).await;
    }

    async fn serve_health_inner<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, peer: NodeId, name: &str) {
        let endpoint = match self.health_endpoint(name) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                let _ = write_response(&mut stream, &Response::Error(e)).await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        let slot = self.publisher_probe_slot(&endpoint, peer);
        if endpoint.report.probe_type.is_some() && slot.is_none() {
            let mut report = endpoint.report;
            report.error = Some(Failure::RateLimited);
            let _ = write_response(&mut stream, &Response::ServiceHealth(report)).await;
            let _ = stream.shutdown().await;
            return;
        }
        let report = match self.prepare_probe(endpoint).await {
            Probe::Complete(report) => report,
            Probe::Http { conn, report, path } => return self.serve_health_http(stream, conn, report, &path).await,
        };
        self.record_publisher_sample(&report);
        let _ = write_response(&mut stream, &Response::ServiceHealth(report)).await;
        let _ = stream.shutdown().await;
    }

    async fn probe_published_service(&self, peer: NodeId, name: &str) -> Result<ServiceHealth, WireError> {
        let endpoint = self.health_endpoint(name)?;
        let slot = self.publisher_probe_slot(&endpoint, peer);
        if endpoint.report.probe_type.is_some() && slot.is_none() {
            let mut report = endpoint.report;
            report.error = Some(Failure::RateLimited);
            return Ok(report);
        }
        let report = match self.prepare_probe(endpoint).await {
            Probe::Complete(report) => report,
            Probe::Http { mut conn, mut report, path } => {
                let host = health_host(&report);
                let result = http_head::<_, tokio::io::Sink>(&mut conn, &host, &path, None).await;
                self.apply_http(&mut report, result);
                report
            }
        };
        self.record_publisher_sample(&report);
        Ok(report)
    }

    /// The management ACL authorizes this separately from status reads. Only a locally
    /// published service can be used, with the publisher's configured probe and budgets.
    pub(crate) async fn managed_probe(&self, peer: NodeId, service: &str) -> Result<ServiceHealth, WireError> {
        use nexus_wire::management::EventLevel;

        let outcome = self.probe_published_service(peer, service).await;
        let (level, kind) = match &outcome {
            Ok(report) if report.error.is_none() => (EventLevel::Info, "service_probe_completed"),
            Ok(_) => (EventLevel::Warning, "service_probe_failed"),
            Err(_) => return outcome,
        };
        self.record_managed_event(level, "probe", kind, None, None);
        outcome
    }

    pub(super) async fn ctl_service_health(
        &self, node: &str, name: &str, probe: bool, agent: Option<&AgentCredential>,
    ) -> Result<ServiceHealth, WireError> {
        let device = self.resolve_for(node, agent)?;
        let body = Request::SvcHealth { name: name.to_string(), probe };
        crate::required_action(&body, &device.name)?;
        if device.node_id == self.me() {
            self.authorize_local_wait(agent, &body).await?;
            if probe {
                self.probe_published_service(self.me(), name).await
            } else {
                self.publisher_health(name)
            }
        } else {
            self.remote_health(&device, name, body, probe, agent).await
        }
    }

    async fn remote_health(
        &self, device: &Device, name: &str, body: Request, probe: bool, agent: Option<&AgentCredential>,
    ) -> Result<ServiceHealth, WireError> {
        let _slot = if probe && self.health_on_metered_path(device.node_id) {
            let target = format!("{}/{}", device.node_id, name);
            match self.service_health.acquire(&target, self.system.now(), true) {
                None => {
                    let mut report = unknown(&device.name, name, &self.name());
                    report.error = Some(Failure::RateLimited);
                    return Ok(report);
                }
                slot => slot,
            }
        } else {
            None
        };
        let start = Instant::now();
        let mut requested = crate::with_ctl_reason(&body, agent).unwrap_or_else(|| body.clone());
        let mut pushed = false;
        let (response, mut stream) = loop {
            match self.open_stream_reply(device, requested.clone(), agent, false).await {
                Ok((Response::Error(e), _, _)) if e.code == ErrorCode::StaleRoster && !pushed => {
                    let _ = timeout(crate::REQUEST_TIMEOUT, self.push_roster(device.node_id)).await;
                    pushed = true;
                }
                Ok((Response::Error(e), _, _)) if e.code == ErrorCode::UnsupportedVersion && requested != body => {
                    requested = body.clone();
                }
                Ok((Response::Error(e), _, _)) => return Err(e),
                Ok((response, stream, _)) => break (response, stream),
                Err(OpenError::Remote(e)) => return Err(e),
                Err(OpenError::StaleRoster) => return Err(internal("对方的名册较旧")),
                Err(OpenError::Io(e)) => {
                    let mut report = unknown(&device.name, name, &self.name());
                    report.error = Some(if self.transport.known_relay_unavailable(device.node_id) {
                        Failure::RelayUnavailable
                    } else if e.kind() == io::ErrorKind::TimedOut {
                        Failure::ConnectTimeout
                    } else {
                        Failure::NodeUnreachable
                    });
                    return Ok(report);
                }
            }
        };
        let connected_ms = elapsed_ms(start);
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
            Response::ServiceHealthStarted(mut report) if probe => {
                report.connect_ms = Some(connected_ms);
                let result = measure_remote_http(&mut stream).await;
                self.apply_http(&mut report, result);
                report
            }
            _ => return Err(internal("对方的服务检查回应无法理解")),
        };
        let _ = timeout(RESPONSE_TIMEOUT, stream.shutdown()).await;
        report.device = device.name.clone();
        report.service = name.to_string();
        report.source = self.name();
        if report.observed_at.is_some() {
            report.observed_at = Some(self.system.now());
        }
        self.service_health.record((device.node_id, name.to_string()), &report);
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_probe_uses_head_and_sends_only_a_first_byte_event() {
        let (mut client, mut service) = tokio::io::duplex(512);
        let (mut out, mut observer) = tokio::io::duplex(512);
        let request = b"HEAD /health HTTP/1.1\r\nHost: web.home.internal\r\nConnection: close\r\n\r\n";
        let fixture = async {
            let mut received = vec![0; request.len()];
            service.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            tokio::time::sleep(Duration::from_millis(40)).await;
            service.write_all(b"H").await.unwrap();
            assert_eq!(read_msg::<_, ServiceHealthEvent>(&mut observer).await.unwrap(), ServiceHealthEvent::FirstByte);
            tokio::time::sleep(Duration::from_millis(40)).await;
            service.write_all(b"TTP/1.1 204\r\nSet-Cookie: private\r\n\r\nsecret").await.unwrap();
        };
        let (result, ()) = tokio::join!(http_head(&mut client, "web.home.internal", "/health", Some(&mut out)), fixture);
        let (status, ttfb, total) = result.unwrap();
        assert_eq!(status, 204);
        assert!(ttfb >= 40 && total >= ttfb + 40, "{ttfb} {total}");
        // No header or response body is forwarded by the health RPC.
        drop(out);
        let mut remainder = Vec::new();
        observer.read_to_end(&mut remainder).await.unwrap();
        assert!(remainder.is_empty());
    }

    #[test]
    fn expired_sample_does_not_return_old_timings() {
        let health = HealthState::default();
        let node = NodeId([5; 32]);
        let fresh = unknown("home", "web", "home");
        let mut old = fresh.clone();
        old.connect_ms = Some(15);
        observed(&mut old, Timestamp(10), Some(true), None);
        health.record((node, "web".into()), &old);
        assert_eq!(health.latest(node, fresh.clone(), Timestamp(11)), old);
        let stale = health.latest(node, fresh, Timestamp(SAMPLE_TTL_MS + 10));
        assert_eq!(stale.state, ServiceHealthState::Stale);
        assert_eq!(stale.observed_at, Some(Timestamp(10)));
        assert!(stale.reachable.is_none() && stale.connect_ms.is_none());
    }

    #[test]
    fn cancelled_probe_releases_concurrency_slot_without_refunding_budget() {
        let health = HealthState::default();
        let now = Timestamp(10);
        let slots: Vec<_> = (0..MAX_IN_FLIGHT).map(|i| health.acquire(&i.to_string(), now, true).unwrap()).collect();
        assert!(health.acquire("after", now, true).is_none());
        drop(slots);
        assert!(health.acquire("0", now, true).is_none());
        assert!(health.acquire("after", now, true).is_some());
        assert!(health.acquire("another", now, true).is_some());
        assert!(health.acquire("too-many", now, true).is_none());
        assert!(health.acquire("after", Timestamp(now.0 + PROBE_WINDOW_MS), true).is_some());
    }
}
