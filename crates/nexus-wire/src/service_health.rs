use nexus_core_proto::Timestamp;
use serde::{Deserialize, Serialize};

/// Publisher opt-in for a check that sends application bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceHealthCheck {
    HttpHead { path: String },
    UdpExchange { request: Vec<u8>, expected: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProbeType {
    TcpConnect,
    HttpHead,
    UdpExchange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealthState {
    Unknown,
    Observed,
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealthError {
    CheckUnconfigured,
    RateLimited,
    NodeUnreachable,
    ServiceRefused,
    ConnectTimeout,
    ResponseTimeout,
    InvalidResponse,
    HttpStatus,
    ReplyMismatch,
}

/// Health observation from the named source. Unknown and stale metrics are absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealth {
    pub device: String,
    pub service: String,
    pub protocol: Option<String>,
    pub probe_type: Option<ServiceProbeType>,
    pub reachable: Option<bool>,
    pub connect_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub observed_at: Option<Timestamp>,
    pub state: ServiceHealthState,
    pub error: Option<ServiceHealthError>,
    pub source: String,
}
