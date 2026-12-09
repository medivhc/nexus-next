//! 审批与询问的推送唤醒（R136）在 Android 外壳一侧：推送开关页与 UnifiedPush 接收器经这里调核心。
//!
//! 推送通道（UnifiedPush 分发器的广播协议）在 Java 里（`UnifiedPushReceiver`、`PushWake`）；这里只把
//! 推送地址登记到核心（`PushSet`）、核对到达的唤醒句柄（`PushWake`）和读状态（`PushStatus`）。

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::json;

fn status_json(r: Result<CtlResponse, String>) -> String {
    match r {
        Ok(CtlResponse::PushStatus(s)) => {
            let mut v = nexus_cli::push_wake_cli::status_value(&s);
            v["ok"] = json!(true);
            v["official_relay_text"] = json!(nexus_cli::push_wake_cli::OFFICIAL_RELAY_TEXT);
            v.to_string()
        }
        Ok(CtlResponse::Error(e)) => json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

pub(crate) fn push_status_json(data_dir: &std::path::Path) -> String {
    status_json(crate::ctl_request_sync(data_dir, CtlRequest::PushStatus))
}

/// `endpoint` 为空串时关闭推送唤醒。
pub(crate) fn push_set_json(data_dir: &std::path::Path, endpoint: &str) -> String {
    let endpoint = Some(endpoint.trim().to_string()).filter(|e| !e.is_empty());
    status_json(crate::ctl_request_sync(data_dir, CtlRequest::PushSet { endpoint }))
}

pub(crate) fn push_wake_json(data_dir: &std::path::Path, message: &str) -> String {
    match crate::ctl_request_sync(data_dir, CtlRequest::PushWake { message: message.to_string() }) {
        Ok(CtlResponse::PushWoken { known, node }) => json!({ "ok": true, "known": known, "node": node }).to_string(),
        Ok(CtlResponse::Error(e)) => json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => json!({ "ok": false, "error": e }).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePushStatus(mut env: JNIEnv, _class: JClass, data_dir: JString) -> jstring {
    let dir = crate::string(&mut env, &data_dir);
    let json = push_status_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePushSet(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    endpoint: JString,
) -> jstring {
    let dir = crate::string(&mut env, &data_dir);
    let endpoint = crate::string(&mut env, &endpoint);
    let json = push_set_json(std::path::Path::new(&dir), &endpoint);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePushWake(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    message: JString,
) -> jstring {
    let dir = crate::string(&mut env, &data_dir);
    let message = crate::string(&mut env, &message);
    let json = push_wake_json(std::path::Path::new(&dir), &message);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_status_without_a_daemon_says_why_and_never_claims_the_official_relay() {
        let dir = std::env::temp_dir().join(format!("nexus-android-push-{}", std::process::id()));
        let v: serde_json::Value = serde_json::from_str(&push_status_json(&dir)).unwrap();
        assert_eq!(v["ok"], false, "{v}");
        assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
        let status = nexus_wire::PushStatus {
            enabled: true,
            endpoint_host: Some("ntfy.example.org".into()),
            nodes: vec![nexus_wire::PushNodeState { node: "home".into(), registered: true, error: None }],
            last_wake: None,
            targets: vec![],
            approvers_without_push: vec![],
            official_relay_deployed: false,
        };
        let v: serde_json::Value = serde_json::from_str(&status_json(Ok(CtlResponse::PushStatus(status)))).unwrap();
        assert_eq!((v["ok"].as_bool(), v["enabled"].as_bool(), v["official_relay_deployed"].as_bool()), (Some(true), Some(true), Some(false)));
        assert!(v["official_relay_text"].as_str().unwrap().contains("官方推送中继未部署"), "{v}");
        assert_eq!(v["nodes"][0]["node"], "home");
    }
}
