//! 手机传感器（R141）的命令行。
//!
//! - agent：`nexus --agent <凭据> sensor capture <手机> photo|audio|location`，每次都要手机上的本人放行；
//! - 手机本机：`nexus sensor status`、`nexus sensor set <项> on|off --allow <agent> --disallow <agent>`；
//! - 采集方：`nexus sensor host poll/fulfil`。Android 上由 App 经同一条控制通道完成；测试里用它扮演假传感器。

use crate::{base64, call, fail, fail_wire, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_wire::{CtlRequest, CtlResponse, HardwareCapture, HardwareKind, SensorJob, SensorStatus};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum SensorCmd {
    /// agent 按次请手机采集一项：photo（拍一张照）、audio（短录音）、location（定位一次）。
    ///
    /// 要以 agent 身份运行，agent 要有 sensor.<项>@<手机> 授权（例如 --grant 'sensor.*@phone'），
    /// 手机上要对这个 agent 打开这一项；每次都在手机上生成只能单次放行的审批单。
    /// 退出码：0 成功；105 没有开放/没有授权/被拒绝/审批超时；106 手机现在不能采集或正忙（不排队）。
    Capture {
        /// 手机的设备名
        node: String,
        /// photo、audio 或 location
        kind: String,
        /// 录音时长（秒，1 到 30，默认 10）
        #[arg(long, value_name = "秒")]
        seconds: Option<u32>,
        /// 把照片或录音写到这个文件（输出里不再带 base64）
        #[arg(long, value_name = "文件")]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 本机（手机）的传感器设置：每项是否打开、对哪些 agent 开放、App 是否能采集
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 设置本机的一项传感器（默认全部关闭）
    Set {
        /// photo、audio 或 location
        kind: String,
        /// on 或 off；不给时不改开关
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
        /// 对这个 agent 开放（可重复）
        #[arg(long = "allow", value_name = "agent")]
        allow: Vec<String>,
        /// 不再对这个 agent 开放（可重复）
        #[arg(long = "disallow", value_name = "agent")]
        disallow: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 采集方（手机 App；测试里的假传感器）
    Host {
        #[command(subcommand)]
        cmd: SensorHostCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum SensorHostCmd {
    /// 报到并取走已放行的采集任务
    Poll {
        /// 现在能采集的项，逗号分隔（photo,audio,location）；空为都不能
        #[arg(long, default_value = "")]
        available: String,
        #[arg(long)]
        json: bool,
    },
    /// 交回一次采集的结果或失败原因
    Fulfil {
        id: String,
        /// 照片或录音文件
        #[arg(long, value_name = "文件")]
        file: Option<PathBuf>,
        /// 文件类型，例如 image/jpeg、audio/mp4
        #[arg(long)]
        mime: Option<String>,
        /// 录音时长（毫秒）
        #[arg(long = "duration-ms")]
        duration_ms: Option<u32>,
        /// 定位结果：纬度,经度,精度米
        #[arg(long, value_name = "纬度,经度,精度米")]
        location: Option<String>,
        /// 采集失败的原因
        #[arg(long)]
        error: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

/// 命令行与界面的项名。
pub fn parse_kind(s: &str) -> Option<HardwareKind> {
    match s {
        "photo" | "camera" => Some(HardwareKind::Camera),
        "audio" | "microphone" => Some(HardwareKind::Microphone),
        "location" => Some(HardwareKind::Location),
        _ => None,
    }
}

pub fn kind_name(k: HardwareKind) -> &'static str {
    match k {
        HardwareKind::Camera => "photo",
        HardwareKind::Microphone => "audio",
        HardwareKind::Location => "location",
    }
}

pub fn status_value(s: &SensorStatus) -> Value {
    json!({
        "kinds": s.kinds.iter().map(|k| json!({
            "kind": kind_name(k.kind), "enabled": k.enabled, "agents": k.agents, "available": k.available,
        })).collect::<Vec<_>>(),
        "hostOnline": s.host_online,
        "active": s.active.as_ref().map(job_value),
    })
}

pub fn job_value(j: &SensorJob) -> Value {
    json!({ "id": j.id, "kind": kind_name(j.kind), "maxMs": j.max_ms, "agent": j.agent_label, "via": j.via, "taken": j.taken })
}

/// 一次采集结果的 JSON（命令行与 MCP 共用）。`saved` 有值时不带 base64。
pub fn capture_value(node: &str, cap: &HardwareCapture, saved: Option<&str>) -> Value {
    let mut v = match cap {
        HardwareCapture::Camera { mime, data } => json!({ "kind": "photo", "mime": mime, "bytes": data.len() }),
        HardwareCapture::Microphone { mime, duration_ms, data } => {
            json!({ "kind": "audio", "mime": mime, "duration_ms": duration_ms, "bytes": data.len() })
        }
        HardwareCapture::Location { lat_e7, lon_e7, accuracy_cm, timestamp_ms } => json!({
            "kind": "location",
            "lat": *lat_e7 as f64 / 1e7, "lon": *lon_e7 as f64 / 1e7, "accuracy_m": *accuracy_cm as f64 / 100.0,
            "lat_e7": lat_e7, "lon_e7": lon_e7, "timestamp_ms": timestamp_ms,
        }),
    };
    v["schema"] = json!(JSON_SCHEMA);
    v["node"] = json!(node);
    if let HardwareCapture::Camera { data, .. } | HardwareCapture::Microphone { data, .. } = cap {
        match saved {
            Some(path) => v["saved"] = json!(path),
            None => v["data_base64"] = json!(base64(data)),
        }
    }
    v
}

async fn request<C: Ctl, K: Sink>(ctl: &C, sink: &mut K, req: CtlRequest) -> Result<CtlResponse, i32> {
    match call(ctl, req).await {
        Ok(CtlResponse::Error(e)) => Err(fail_wire(sink, &e)),
        Ok(r) => Ok(r),
        Err(e) => Err(fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}），请先运行 nexus daemon"))),
    }
}

fn unexpected<K: Sink>(sink: &mut K, r: &CtlResponse) -> i32 {
    fail(sink, crate::EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{r:?}"))
}

fn kind_or_fail<K: Sink>(sink: &mut K, s: &str) -> Result<HardwareKind, i32> {
    parse_kind(s).ok_or_else(|| fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("传感器应为 photo、audio 或 location：{s}")))
}

fn status_text(s: &SensorStatus) -> String {
    let mut out = format!("采集方（手机 App）：{}\n", if s.host_online { "在线" } else { "不在线" });
    for k in &s.kinds {
        out.push_str(&format!(
            "{:<9} {}  {}  开放给：{}\n",
            kind_name(k.kind),
            if k.enabled { "开" } else { "关" },
            if k.available { "可采集" } else { "不可采集" },
            if k.agents.is_empty() { "（无）".to_string() } else { k.agents.join(", ") }
        ));
    }
    out
}

pub(crate) async fn run<C: Ctl, K: Sink>(cmd: &SensorCmd, ctl: &C, sink: &mut K) -> i32 {
    match run_inner(cmd, ctl, sink).await {
        Ok(code) | Err(code) => code,
    }
}

async fn run_inner<C: Ctl, K: Sink>(cmd: &SensorCmd, ctl: &C, sink: &mut K) -> Result<i32, i32> {
    match cmd {
        SensorCmd::Capture { node, kind, seconds, out, json } => {
            let k = kind_or_fail(sink, kind)?;
            let max_ms = match (k, seconds) {
                (HardwareKind::Microphone, Some(s)) => s.saturating_mul(1000),
                (_, Some(_)) => return Err(fail(sink, EXIT_INVALID_INPUT, "invalid_input", "只有 audio 能指定 --seconds")),
                _ => 0,
            };
            let r = request(ctl, sink, CtlRequest::SensorCapture { node: node.clone(), kind: k, max_ms }).await?;
            let CtlResponse::SensorCaptured { node, capture } = r else { return Err(unexpected(sink, &r)) };
            let mut saved = None;
            if let (Some(path), HardwareCapture::Camera { data, .. } | HardwareCapture::Microphone { data, .. }) = (out, &capture) {
                if let Err(e) = std::fs::write(path, data) {
                    return Err(fail(sink, crate::EXIT_INTERNAL, "internal", &format!("写不了 {}：{e}", path.display())));
                }
                saved = Some(path.display().to_string());
            }
            let v = capture_value(&node, &capture, saved.as_deref());
            if *json {
                sink.out(format!("{v}\n").as_bytes());
            } else {
                let line = match &capture {
                    HardwareCapture::Location { .. } => {
                        format!("{node} 的位置：{:.6}, {:.6}（±{} 米）\n", v["lat"].as_f64().unwrap_or_default(), v["lon"].as_f64().unwrap_or_default(), v["accuracy_m"])
                    }
                    _ => format!("{node}：{}（{}，{} 字节）{}\n", v["kind"].as_str().unwrap_or_default(), v["mime"].as_str().unwrap_or_default(), v["bytes"], saved.map(|p| format!("，已存到 {p}")).unwrap_or_default()),
                };
                sink.out(line.as_bytes());
            }
            Ok(0)
        }
        SensorCmd::Status { json } => {
            let r = request(ctl, sink, CtlRequest::SensorStatus).await?;
            let CtlResponse::SensorStatus(s) = r else { return Err(unexpected(sink, &r)) };
            let text = if *json { format!("{}\n", status_value(&s)) } else { status_text(&s) };
            sink.out(text.as_bytes());
            Ok(0)
        }
        SensorCmd::Set { kind, state, allow, disallow, json } => {
            let k = kind_or_fail(sink, kind)?;
            let agents = if allow.is_empty() && disallow.is_empty() {
                None
            } else {
                let r = request(ctl, sink, CtlRequest::SensorStatus).await?;
                let CtlResponse::SensorStatus(s) = r else { return Err(unexpected(sink, &r)) };
                let mut list: Vec<String> = s.kinds.iter().find(|x| x.kind == k).map(|x| x.agents.clone()).unwrap_or_default();
                list.extend(allow.iter().cloned());
                list.retain(|a| !disallow.contains(a));
                Some(list)
            };
            let enabled = state.as_deref().map(|s| s == "on");
            let r = request(ctl, sink, CtlRequest::SensorSet { kind: k, enabled, agents }).await?;
            let CtlResponse::SensorStatus(s) = r else { return Err(unexpected(sink, &r)) };
            let text = if *json { format!("{}\n", status_value(&s)) } else { status_text(&s) };
            sink.out(text.as_bytes());
            Ok(0)
        }
        SensorCmd::Host { cmd: SensorHostCmd::Poll { available, json } } => {
            let mut kinds = Vec::new();
            for item in available.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                kinds.push(kind_or_fail(sink, item)?);
            }
            let r = request(ctl, sink, CtlRequest::SensorHostPoll { available: kinds }).await?;
            let CtlResponse::SensorJobs(jobs) = r else { return Err(unexpected(sink, &r)) };
            let text = if *json {
                format!("{}\n", json!({ "jobs": jobs.iter().map(job_value).collect::<Vec<_>>() }))
            } else {
                jobs.iter().map(|j| format!("{} {} {}ms agent {}\n", j.id, kind_name(j.kind), j.max_ms, j.agent_label)).collect()
            };
            sink.out(text.as_bytes());
            Ok(0)
        }
        SensorCmd::Host { cmd: SensorHostCmd::Fulfil { id, file, mime, duration_ms, location, error, json } } => {
            let result = match (error, location, file) {
                (Some(e), None, None) => Err(e.clone()),
                (None, Some(loc), None) => {
                    let parts: Vec<f64> = loc.split(',').filter_map(|p| p.trim().parse().ok()).collect();
                    let [lat, lon, acc] = parts[..] else {
                        return Err(fail(sink, EXIT_INVALID_INPUT, "invalid_input", "--location 的格式是 纬度,经度,精度米"));
                    };
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                    Ok(HardwareCapture::Location {
                        lat_e7: (lat * 1e7).round() as i64,
                        lon_e7: (lon * 1e7).round() as i64,
                        accuracy_cm: (acc * 100.0).round().clamp(0.0, u32::MAX as f64) as u32,
                        timestamp_ms: now,
                    })
                }
                (None, None, Some(path)) => {
                    let data = std::fs::read(path).map_err(|e| fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("读不了 {}：{e}", path.display())))?;
                    let mime = mime.clone().unwrap_or_default();
                    Ok(match duration_ms {
                        Some(d) => HardwareCapture::Microphone { mime, duration_ms: *d, data },
                        None => HardwareCapture::Camera { mime, data },
                    })
                }
                _ => return Err(fail(sink, EXIT_INVALID_INPUT, "invalid_input", "--file、--location、--error 三选一")),
            };
            request(ctl, sink, CtlRequest::SensorHostFulfil { id: id.clone(), result }).await?;
            if *json {
                sink.out(format!("{}\n", json!({ "id": id, "ok": true })).as_bytes());
            }
            Ok(0)
        }
    }
}
