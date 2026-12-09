//! 手机传感器（R141）在 Android 外壳一侧：审批通知的写法、采集方报到取任务、交回结果。
//!
//! 外壳（ApprovalNotifier）每 3 秒报一次能采集的项并取走已放行的任务；SensorCaptureActivity 采集后把结果写进
//! App 私有缓存里的临时文件，经 `nativeSensorHostFulfil` 交回。这里读完就删掉文件：结果只交给发起的 agent 一次，
//! 手机不留副本。

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use nexus_wire::{CtlRequest, CtlResponse, HardwareCapture, HardwareKind};
use serde_json::{json, Value};

/// 审批单的能力是不是手机传感器；是的话给出项名。
pub(crate) fn sensor_kind(capability: &str) -> Option<HardwareKind> {
    match capability {
        "sensor.camera" => Some(HardwareKind::Camera),
        "sensor.microphone" => Some(HardwareKind::Microphone),
        "sensor.location" => Some(HardwareKind::Location),
        _ => None,
    }
}

fn verb(kind: HardwareKind) -> &'static str {
    match kind {
        HardwareKind::Camera => "拍照",
        HardwareKind::Microphone => "录音",
        HardwareKind::Location => "定位",
    }
}

/// 手机传感器审批单的通知：标题写明要采集什么；只有“放行一次并采集”和“拒绝”（`sensor` 为真）。
pub(crate) fn decorate_notice(n: &mut Value, a: &nexus_wire::ApprovalInfo) {
    let Some(kind) = sensor_kind(&a.capability) else { return };
    n["sensor"] = json!(nexus_cli::sensor_cli::kind_name(kind));
    n["title"] = json!(format!("{} 想用这台手机{}", a.agent_label, verb(kind)));
    let mut text = a.detail.clone();
    text.push('\n');
    text.push_str(&match &a.reason {
        Some(r) => format!("理由：{r}"),
        None => "未说明原因".to_string(),
    });
    text.push_str(&format!("\n经 {}；只能在这台手机上单次放行，结果只交给它一次；没人裁决时到期自动拒绝", a.via));
    n["text"] = json!(text);
}

fn kinds_from_csv(csv: &str) -> Vec<HardwareKind> {
    csv.split(',').filter_map(|s| nexus_cli::sensor_cli::parse_kind(s.trim())).collect()
}

pub(crate) fn host_poll_json(data_dir: &std::path::Path, available: &str) -> String {
    match crate::ctl_request_sync(data_dir, CtlRequest::SensorHostPoll { available: kinds_from_csv(available) }) {
        Ok(CtlResponse::SensorJobs(jobs)) => {
            json!({ "ok": true, "jobs": jobs.iter().map(nexus_cli::sensor_cli::job_value).collect::<Vec<_>>() }).to_string()
        }
        Ok(CtlResponse::Error(e)) => json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

/// 外壳交回的结果：`{"error": 原因}`，或 `{"kind": "photo"|"audio", "mime", "file", "duration_ms"}`，
/// 或 `{"kind": "location", "lat", "lon", "accuracy_m", "timestamp_ms"}`。照片和录音的临时文件读完即删。
pub(crate) fn parse_result(v: &Value) -> Result<HardwareCapture, String> {
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(e.to_string());
    }
    let kind = v.get("kind").and_then(Value::as_str).unwrap_or_default();
    match kind {
        "photo" | "audio" => {
            let path = v.get("file").and_then(Value::as_str).ok_or("缺少采集文件")?;
            let data = std::fs::read(path).map_err(|e| format!("读不了采集文件：{e}"));
            let _ = std::fs::remove_file(path);
            let data = data?;
            let mime = v.get("mime").and_then(Value::as_str).unwrap_or_default().to_string();
            Ok(if kind == "photo" {
                HardwareCapture::Camera { mime, data }
            } else {
                let duration_ms = v.get("duration_ms").and_then(Value::as_u64).unwrap_or(0).min(u32::MAX as u64) as u32;
                HardwareCapture::Microphone { mime, duration_ms, data }
            })
        }
        "location" => {
            let num = |k: &str| v.get(k).and_then(Value::as_f64).ok_or_else(|| format!("定位结果缺少 {k}"));
            Ok(HardwareCapture::Location {
                lat_e7: (num("lat")? * 1e7).round() as i64,
                lon_e7: (num("lon")? * 1e7).round() as i64,
                accuracy_cm: (num("accuracy_m")? * 100.0).round().clamp(0.0, u32::MAX as f64) as u32,
                timestamp_ms: v.get("timestamp_ms").and_then(Value::as_u64).unwrap_or(0),
            })
        }
        _ => Err("不认识的采集结果".into()),
    }
}

pub(crate) fn host_fulfil_json(data_dir: &std::path::Path, id: &str, result: &str) -> String {
    let parsed: Value = serde_json::from_str(result).unwrap_or_else(|_| json!({ "error": "采集结果格式不对" }));
    let result = parse_result(&parsed);
    match crate::ctl_request_sync(data_dir, CtlRequest::SensorHostFulfil { id: id.to_string(), result }) {
        Ok(CtlResponse::Ok) => json!({ "ok": true }).to_string(),
        Ok(CtlResponse::Error(e)) => json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSensorHostPoll(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    available: JString,
) -> jstring {
    let dir = crate::string(&mut env, &data_dir);
    let available = crate::string(&mut env, &available);
    let json = host_poll_json(std::path::Path::new(&dir), &available);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSensorHostFulfil(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    id: JString,
    result: JString,
) -> jstring {
    let dir = crate::string(&mut env, &data_dir);
    let (id, result) = (crate::string(&mut env, &id), crate::string(&mut env, &result));
    let json = host_fulfil_json(std::path::Path::new(&dir), &id, &result);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_tickets_say_what_is_captured_and_results_are_parsed_once() {
        // covers: R141
        let a = nexus_wire::ApprovalInfo {
            id: "a1b2c3d4".into(),
            node: "phone".into(),
            agent_label: "cam".into(),
            agent_id: nexus_core_proto::PublicKey([3; 32]),
            via: "laptop".into(),
            capability: "sensor.microphone".into(),
            resource: "phone".into(),
            detail: "手机传感器：短录音（最长 10 秒）".into(),
            reason: Some("听会议室".into()),
            created_at: nexus_core_proto::Timestamp(1_000),
            deadline: nexus_core_proto::Timestamp(46_000),
        };
        let mut n = crate::approval_notice(&a);
        decorate_notice(&mut n, &a);
        assert_eq!(n["sensor"], "audio");
        assert_eq!(n["title"], "cam 想用这台手机录音");
        assert!(n["text"].as_str().unwrap().starts_with("手机传感器：短录音（最长 10 秒）\n理由：听会议室"), "{n}");
        let exec = nexus_wire::ApprovalInfo { capability: "term.exec".into(), ..a };
        let mut other = crate::approval_notice(&exec);
        let before = other.clone();
        decorate_notice(&mut other, &exec);
        assert_eq!(other, before);

        // 照片文件读完就删掉。
        let path = std::env::temp_dir().join(format!("nexus-r141-android-{}.jpg", std::process::id()));
        std::fs::write(&path, [0xff, 0xd8]).unwrap();
        let cap = parse_result(&json!({ "kind": "photo", "mime": "image/jpeg", "file": path.to_str().unwrap() })).unwrap();
        assert_eq!(cap, HardwareCapture::Camera { mime: "image/jpeg".into(), data: vec![0xff, 0xd8] });
        assert!(!path.exists(), "采集文件应当在交回后删除");
        let loc = parse_result(&json!({ "kind": "location", "lat": 31.2304, "lon": 121.4737, "accuracy_m": 5.0, "timestamp_ms": 7 })).unwrap();
        assert_eq!(loc, HardwareCapture::Location { lat_e7: 312_304_000, lon_e7: 1_214_737_000, accuracy_cm: 500, timestamp_ms: 7 });
        assert_eq!(parse_result(&json!({ "error": "没有相机权限" })), Err("没有相机权限".into()));
        assert_eq!(kinds_from_csv("photo, location,bogus"), vec![HardwareKind::Camera, HardwareKind::Location]);
    }

}
