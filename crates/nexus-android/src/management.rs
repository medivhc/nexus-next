use jni::{objects::{JClass, JString}, sys::jstring, JNIEnv};
use nexus_cli::management::{self, Error, Request};
use nexus_cli::UnixCtl;
use serde_json::{json, Value};
use std::path::Path;

fn envelope(env: JNIEnv, response: Result<Value, Error>) -> jstring {
    let body = match response {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(error) => json!({ "ok": false, "error": error }),
    };
    env.new_string(body.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn controller(dir: &str) -> (UnixCtl, Result<tokio::runtime::Runtime, Error>) {
    let ctl = UnixCtl::new(Path::new(dir), None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new("runtime", "无法启动本机控制请求"));
    (ctl, runtime)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeManagement(
    mut env: JNIEnv,
    _class: JClass,
    dir: JString,
    request: JString,
) -> jstring {
    let dir = super::string(&mut env, &dir);
    let request = super::string(&mut env, &request);
    let response = (|| {
        let request = serde_json::from_str::<Request>(&request)
            .map_err(|_| Error::new("invalid_input", "不支持的管理请求"))?;
        let (ctl, runtime) = controller(&dir);
        runtime?.block_on(management::query_in_dir(Path::new(&dir), &ctl, request))
    })();
    envelope(env, response)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeManagementService(
    mut env: JNIEnv,
    _class: JClass,
    dir: JString,
    device: JString,
    service: JString,
) -> jstring {
    let (dir, device, service) = (
        super::string(&mut env, &dir),
        super::string(&mut env, &device),
        super::string(&mut env, &service),
    );
    // R209：http 服务映射到本机回环端口（浏览器的安全上下文）；其它协议仍返回 .internal 地址。
    let response = crate::local_forward::open_service(&dir, &device, &service);
    envelope(env, response)
}

/// 现在开着的本机回环映射（R209）。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeLocalForwardState(
    env: JNIEnv,
    _class: JClass,
    _dir: JString,
) -> jstring {
    envelope(env, Ok(crate::local_forward::state_json()))
}

/// 停掉本机回环映射（R209）：`device` / `service` 为空串表示不限。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeLocalForwardStop(
    mut env: JNIEnv,
    _class: JClass,
    _dir: JString,
    device: JString,
    service: JString,
) -> jstring {
    let (device, service) = (super::string(&mut env, &device), super::string(&mut env, &service));
    envelope(env, Ok(crate::local_forward::stop_json(&device, &service)))
}
