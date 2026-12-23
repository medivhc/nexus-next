//! 手机侧「打开服务」的本机回环映射（R209，`docs/feature-points/android-localhost-forward.md`）。
//!
//! 浏览器的安全上下文只认 `https://` 与 `localhost` / `127.0.0.1` / `::1`，`http://<服务>.<设备>.internal`
//! 不是。这里把已发布的 HTTP 服务映射到 `127.0.0.1:<端口>`，每个连接仍走常驻程序的
//! `svc.connect@<设备>/svc/<服务>` 授权与审计。映射表与转发在 `nexus_cli::local_forward`，
//! 这里只负责应用进程里的常驻运行时与 JNI 之间的转换。

use nexus_cli::local_forward::{LocalForwards, DEFAULT_LIMIT, DEFAULT_TTL};
use nexus_cli::management::{self, Error};
use nexus_cli::UnixCtl;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// 本机映射的转发任务跑在这一个后台线程的运行时上：JNI 调用是同步的，每次现建的运行时
/// （如管理请求那样）一返回就会把监听任务一起丢掉。
fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("nexus-local-forward")
            .enable_all()
            .build()
            .expect("无法启动本机转发的运行时")
    })
}

fn forwards() -> &'static Arc<LocalForwards> {
    static FORWARDS: OnceLock<Arc<LocalForwards>> = OnceLock::new();
    FORWARDS.get_or_init(|| Arc::new(LocalForwards::new(DEFAULT_LIMIT, DEFAULT_TTL)))
}

/// VPN 停止时清掉所有本机映射（端口随之关闭）。
pub fn stop_all() {
    forwards().stop(None, None);
}

/// 打开一个服务：`http` 走本机回环映射，返回 `http://127.0.0.1:<端口>`；
/// 其它协议保持原来的 `.internal` 地址（查看器、命令行自己按协议访问）。
///
/// 这里已经查过一次服务列表（`authorized_service`，最长 20 秒），所以把协议直接传给
/// `open_checked`，不再让转发表重复查一遍；最坏耗时从三段串行（60 秒）降到两段（40 秒）。
pub fn open_service(data_dir: &str, device: &str, service: &str) -> Result<Value, Error> {
    let ctl = UnixCtl::new(Path::new(data_dir), None);
    let info = runtime().block_on(management::authorized_service(&ctl, device, service))?;
    if !matches!(info.proto.as_str(), "http" | "tcp" | "udp" | "vnc" | "rdp" | "ssh") {
        return Err(Error::new("unsupported_protocol", "不支持打开此协议"));
    }
    if info.proto == "http" {
        let opened = runtime().block_on(forwards().open_checked(&ctl, device, service, &info.proto))?;
        return Ok(json!({
            "address": opened.address,
            "launched": false,
            "note": "仅本机可访问，其他应用也能连；停止 Nexus 或到期后端口关闭。",
            "port": opened.port,
            "expires_at_ms": opened.expires_at_ms,
        }));
    }
    Ok(json!({
        "address": format!("{}://{service}.{device}.internal", info.proto),
        "launched": false,
        "note": null,
    }))
}

/// 现在开着的本机映射。
pub fn state_json() -> Value {
    json!({ "forwards": forwards().state() })
}

/// 停掉映射：`device` / `service` 为空串表示不限。返回停掉的条数与剩余映射。
pub fn stop_json(device: &str, service: &str) -> Value {
    let stopped = forwards().stop((!device.is_empty()).then_some(device), (!service.is_empty()).then_some(service));
    json!({ "stopped": stopped, "forwards": forwards().state() })
}

#[cfg(test)]
mod tests {
    // covers: R209
    use super::*;

    #[test]
    fn state_reports_no_mapping_and_stop_is_counted() {
        assert_eq!(state_json()["forwards"], json!([]));
        let stopped = stop_json("", "");
        assert_eq!(stopped["stopped"], json!(0));
        assert_eq!(stopped["forwards"], json!([]));
        // 指定具体设备与服务也能安全调用（没有映射时只是 0 条）。
        assert_eq!(stop_json("home", "web")["stopped"], json!(0));
    }
}
