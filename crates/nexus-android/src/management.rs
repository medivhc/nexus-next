use jni::{objects::{JClass, JString}, sys::jstring, JNIEnv};
use nexus_cli::management::{self, Error, OpenedService, Request};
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
    let response = (|| {
        let (ctl, runtime) = controller(&dir);
        let info = runtime?.block_on(management::authorized_service(&ctl, &device, &service))?;
        if !matches!(info.proto.as_str(), "http" | "tcp" | "udp" | "vnc" | "rdp" | "ssh") {
            return Err(Error::new("unsupported_protocol", "不支持打开此协议"));
        }
        let address = format!("{}://{service}.{device}.internal", info.proto);
        let opened = OpenedService { address, launched: false, note: None };
        serde_json::to_value(opened).map_err(|_| Error::new("internal", "无法编码服务地址"))
    })();
    envelope(env, response)
}
