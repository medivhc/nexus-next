//! Owner-facing, allowlisted view of the local daemon for the native UI.

use crate::{call, exit_for, path_str, Ctl, UnixCtl};
use nexus_wire::{CtlRequest, CtlResponse, ServiceInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Uses the same data directory convention as the CLI.
pub fn default_data_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("NEXUS_DATA_DIR") {
        return path.into();
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(path).join("nexus");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".local/share/nexus")
}

/// UI code can send these requests, never an arbitrary control protocol message.
#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Devices,
    Paths { device: String },
    Services { device: String },
    ServiceHealth { device: String, service: String, probe: bool },
    Flows,
    RoutePreview { target: String },
    RouteAudit,
}

#[derive(Debug, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

/// Requests are read-only except for the explicitly user-triggered service probe.
/// Sample times remain null if the transport does not provide one.
pub async fn query<C: Ctl>(ctl: &C, request: Request) -> Result<Value, Error> {
    let request = match request {
        Request::Devices => CtlRequest::List,
        Request::Paths { device } => CtlRequest::Paths { device: Some(identifier(device)?) },
        Request::Services { device } => CtlRequest::Services { node: identifier(device)? },
        Request::ServiceHealth { device, service, probe } => {
            let _ = (identifier(device)?, identifier(service)?, probe);
            return Err(Error::new("diagnostics_unavailable", "本机版本尚未提供服务检查"));
        }
        Request::Flows => return Err(Error::new("diagnostics_unavailable", "本机版本尚未提供连接归因")),
        Request::RoutePreview { target } => {
            if target.len() > 512 || target.is_empty() || target.chars().any(char::is_control) {
                return Err(Error::new("invalid_input", "目标应为主机名或地址及端口"));
            }
            CtlRequest::RouteExplain { target }
        }
        Request::RouteAudit => CtlRequest::RouteAudit,
    };
    read(ctl, request).await
}

async fn read<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<Value, Error> {
    let response = tokio::time::timeout(Duration::from_secs(20), call(ctl, request))
        .await
        .map_err(|_| Error::new("timeout", "本机常驻程序没有及时回应"))?
        .map_err(|_| Error::new("daemon_unreachable", "连不上本机常驻程序，请确认 Nexus 已启动"))?;
    let read_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
    match response {
        CtlResponse::List(entries) => {
            let devices: Vec<_> = entries.into_iter().map(|entry| {
                let report = entry.report;
                json!({
                    "id": report.node_id.to_string(),
                    "name": report.name,
                    "online": report.online,
                    "isSelf": entry.is_self,
                    "kind": path_str(report.path),
                    "rttMs": report.online.then_some(report.rtt_ms).flatten(),
                    "observedAt": null,
                })
            }).collect();
            Ok(json!({ "devices": devices, "readAt": read_at }))
        }
        CtlResponse::Paths(entries) => {
            let paths: Vec<_> = entries.into_iter().flat_map(|entry| entry.paths).map(|path| {
                json!({
                    "kind": path_str(Some(path.kind)),
                    "local": path.local,
                    "remote": path.remote,
                    "rttMs": (path.rtt_us != 0).then_some(path.rtt_us as f64 / 1000.0),
                    "txBytes": path.tx_bytes,
                    "rxBytes": path.rx_bytes,
                    "metered": path.metered,
                    "observedAt": null,
                })
            }).collect();
            Ok(json!({ "paths": paths, "readAt": read_at }))
        }
        CtlResponse::Services { node, services } => {
            let services: Vec<_> = services
                .into_iter()
                .map(|service| json!({ "name": service.name, "protocol": service.proto }))
                .collect();
            Ok(json!({ "device": node, "services": services, "readAt": read_at }))
        }
        CtlResponse::Explained(explanation) => Ok(json!({ "source": "predicted", "explanation": explanation })),
        CtlResponse::RouteAudit(audit) => Ok(json!({ "source": "predicted", "audit": audit })),
        CtlResponse::Error(err) => {
            let (_, code) = exit_for(err.code);
            Err(Error::new(code, err.message))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序不支持这一诊断请求")),
    }
}

pub fn identifier(value: String) -> Result<String, Error> {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::new("invalid_input", "设备或服务标识不合法"));
    }
    Ok(value)
}

pub async fn authorized_service<C: Ctl>(ctl: &C, device: &str, service: &str) -> Result<ServiceInfo, Error> {
    let device = identifier(device.to_string())?;
    let service = identifier(service.to_string())?;
    let response = tokio::time::timeout(Duration::from_secs(20), call(ctl, CtlRequest::Services { node: device }))
        .await
        .map_err(|_| Error::new("timeout", "设备未及时返回服务列表"))?
        .map_err(|_| Error::new("daemon_unreachable", "连不上本机常驻程序"))?;
    match response {
        CtlResponse::Services { services, .. } => services
            .into_iter()
            .find(|item| item.name == service)
            .ok_or_else(|| Error::new("not_found", "未找到当前身份可用的服务")),
        CtlResponse::Error(err) => {
            let (_, code) = exit_for(err.code);
            Err(Error::new(code, err.message))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回服务列表")),
    }
}

#[derive(Serialize)]
pub struct OpenedService {
    pub address: String,
    pub launched: bool,
    pub note: Option<String>,
}

/// Desktop transport for explicitly opened services. Only loopback listeners are
/// created, and every accepted connection goes through the daemon's authorization.
pub async fn open_desktop_service(
    ctl: UnixCtl,
    device: String,
    service: String,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<OpenedService, Error> {
    let info = authorized_service(&ctl, &device, &service).await?;
    if info.proto == "udp" {
        return Err(Error::new("udp_requires_tun", "UDP 服务请在完整节点中按设备和服务名访问"));
    }
    if !matches!(info.proto.as_str(), "tcp" | "http" | "vnc" | "rdp") {
        return Err(Error::new("unsupported_protocol", "本机管理界面不支持打开此协议"));
    }
    let probe = tokio::time::timeout(Duration::from_secs(20), crate::open_connect(&ctl, &device, &service))
        .await
        .map_err(|_| Error::new("timeout", "服务连接超时"))?
        .map_err(|(_, code, message)| Error::new(code, message))?;
    let _ = probe.tx.try_send(nexus_wire::Input::CloseStdin);
    drop(probe);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| Error::new("local_listener", "无法建立本机服务转发"))?;
    let local = listener.local_addr().map_err(|_| Error::new("local_listener", "无法读取本机服务地址"))?;
    let address = format!("{}://{}", info.proto, local);
    let launch = match info.proto.as_str() {
        "http" => Some(crate::launch_browser(&address)),
        "vnc" | "rdp" => Some(crate::desktop::launch_viewer(&info.proto, local.port())),
        _ => None,
    };
    let launched = launch.as_ref().is_some_and(Result::is_ok);
    let note = launch.and_then(Result::err).map(|_| "当前系统没有可用的查看器，可以复制服务地址。".to_string());
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(
            Duration::from_secs(30 * 60),
            crate::forward_forever(&ctl, &listener, &device, &service),
        ).await;
    });
    Ok(OpenedService { address, launched, note })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_management_actions() {
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"exec","command":"id"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices","agent":"key"}"#).is_err());
        assert!(identifier("home-NAS".into()).is_ok());
        assert!(identifier("home/other".into()).is_err());
    }
}
