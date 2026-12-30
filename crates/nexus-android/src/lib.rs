//! Android 应用里的 Nexus 核心。
//!
//! 应用（`link.bewith.nexus`）的 VpnService 建好网卡后调用 `nativeStart`，把网卡的文件描述符交过来；
//! 常驻程序在一个自己的线程里运行，和命令行的 `nexus daemon` 是同一份代码（[`nexus_cli::daemon`]）。
//! 控制方式也一样：应用数据目录里的控制套接字。
//!
//! 这里有 unsafe：JNI 导出函数要求不改名（`no_mangle`），网卡来自一个原始文件描述符。

mod backup;
#[cfg(target_os = "android")]
mod registered_source;
mod dns_probe;
mod local_forward;
#[cfg(target_os = "android")]
mod task_authority_screen;
mod network_invite;
mod management;
mod managed_platform;
mod security_overview;
mod signed_approval;
mod sensors;
mod push_wake;
pub mod egress;
pub mod mobile_power;
pub mod policy_notice;
pub mod quick_tile;
pub mod vpn_state;

use jni::objects::{JBooleanArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jobjectArray, jstring};
use jni::JNIEnv;
use nexus_cli::daemon;
use nexus_cli::tun::{AppRouter, TrafficObserver, TunRouting};
use nexus_net_core::{route::Outbound, Target};
use nexus_runtime::node_management::ManagedPlatform;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// 完整节点的网段，和应用里 VpnService 配的地址、路由、名字服务一致。
pub const TUN_NET: &str = "198.18.0.0/16";

struct DaemonStop {
    signal: Option<oneshot::Sender<()>>,
}

static STOP: Mutex<Option<DaemonStop>> = Mutex::new(None);
/// 核心运行时上一次异常退出的原因（R147）：重新启动时清掉。
static LAST_EXIT: Mutex<Option<String>> = Mutex::new(None);

struct StartNetwork {
    relay_override: Option<String>,
    rendezvous_override: Option<String>,
    connection_json: Option<String>,
    discovery: bool,
    power_mode: nexus_net_core::power::PowerMode,
}

struct StartAdapters {
    router: Option<AppRouter>,
    traffic: Option<TrafficObserver>,
    platform: ManagedPlatform,
    activation: Option<(i64, Arc<managed_platform::AndroidService>)>,
    #[cfg(target_os = "android")]
    egress: egress::android_jni::Providers,
}

/// 启动常驻程序。返回 0 表示已经启动；之后的错误写到数据目录里的 daemon.log。
/// `rendezvous` 和 `nexus daemon --rendezvous` 一样：空串或 `default` 跟随 `discovery`，`disabled` 不用，其余是地址
/// （自建网络里用锚点的 `https://<锚点>/pkarr`）。
fn start(
    data_dir: PathBuf,
    name: String,
    tun_fd: OwnedFd,
    network: StartNetwork,
    adapters: StartAdapters,
) -> Result<(), String> {
    let StartNetwork { relay_override, rendezvous_override, connection_json, discovery, power_mode } = network;
    // 在创建线程/改变状态前验证连接配置与候选，非法输入直接使本次启动失败。
    let (config, extra_rendezvous) = start_transport(
        relay_override.as_deref(),
        rendezvous_override.as_deref(),
        connection_json.as_deref(),
        discovery,
    )?;
    // Staged no-VPN enrollment owns an operation-local egress grant. Do not
    // start the VPN daemon concurrently with its physical-network operation.
    let _enrollment = network_invite::ENROLLMENT.try_lock().map_err(|_| "入网申请进行中")?;
    let mut stop = STOP.lock().map_err(|_| "状态损坏".to_string())?;
    if stop.is_some() {
        return Err("已经在运行".into());
    }
    // START/STOP serializes Task Authority activation independently of the
    // existing RegisteredWorkspaceOwner. Use only the selected private directory.
    #[cfg(target_os = "android")]
    let _ = nexus_cli::retire_android_owner_runtime();
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("无法创建数据目录：{e}"))?;
    let _ = mobile_power::enforce_mobile_leaf_no_transit(&data_dir);
    #[cfg(target_os = "android")]
    let owner_activation = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&data_dir)
            .and_then(nexus_cli::begin_android_owner_runtime)
            .ok()
    };
    redirect_stderr(&data_dir.join("daemon.log"));
    // 连接诊断日志（R174）：核心线程崩溃时也要留下记录。
    nexus_fabric::diag::init(data_dir.join(nexus_fabric::diag::FILE_NAME), false);
    nexus_fabric::diag::install_panic_hook();
    let pool = daemon::parse_tun_net(TUN_NET).ok_or("网段不合法")?;
    let (tx, rx) = oneshot::channel();
    let StartAdapters { router, traffic, platform, activation, #[cfg(target_os = "android")] egress } = adapters;
    #[cfg(target_os = "android")]
    egress.install();
    *stop = Some(DaemonStop { signal: Some(tx) });
    if let Ok(mut last) = LAST_EXIT.lock() {
        *last = None;
    }
    if let Err(e) = std::thread::Builder::new()
        .name("nexus".into())
        .spawn(move || {
            let log = data_dir.join("daemon.log");
            // ipstack closes active TCP flows with block_in_place.
            let result = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
                .and_then(|rt| {
                    rt.block_on(async {
                        // Only the original ticket may finish this asynchronous read.
                        #[cfg(target_os = "android")]
                        if let Some(ticket) = owner_activation {
                            tokio::spawn(async move {
                                if ticket.ready().await.is_ok() {
                                    eprintln!("TASK_OWNER_LIFECYCLE_READY");
                                }
                            });
                        }
                        // 网卡要在运行时里注册到事件循环。
                        // SAFETY: VpnService.establish() 给出的描述符，所有权交给我们（Java 一侧 detachFd）。
                        let device = unsafe { tun_rs::AsyncDevice::from_fd(tun_fd.into_raw_fd()) }
                            .map_err(|e| format!("网卡：{e}"))?;
                        let opts = daemon::Options {
                            #[cfg(target_os = "linux")]
                            managed_services: Vec::new(),
                            data_dir: data_dir.clone(),
                            agent_socket: data_dir.join("agent.sock"),
                            name: Some(name),
                            config,
                            proxy: None,
                            tun: Some(daemon::Tun::Device {
                                device,
                                label: "android-vpn".into(),
                                pool,
                                app_router: router,
                                on_traffic: traffic,
                            }),
                            exit_to_own_addresses: false,
                            mesh: daemon::MeshOptions { extra_rendezvous, ..Default::default() },
                            host: Default::default(),
                            power_mode: Some(power_mode),
                        };
                        daemon::run_with_managed_platform(opts, async {
                            let _ = rx.await;
                        }, platform)
                        .await
                        .map_err(|e| e.to_string())
                    })
                });
            let line = match &result {
                Ok(()) => "nexus: 已停止\n".to_string(),
                Err(e) => format!("nexus: {e}\n"),
            };
            let _ = std::fs::OpenOptions::new().create(true).append(true).open(&log).and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
            if let Ok(s) = STOP.lock() {
                let requested = s.as_ref().is_some_and(|daemon| daemon.signal.is_none());
                nexus_fabric::diag::emit(
                    "runtime.exit",
                    nexus_fabric::diag::json!({
                        "requested": requested,
                        "error": result.as_ref().err(),
                    }),
                );
            }
            if let Ok(mut s) = STOP.lock() {
                // 没有被要求停止就退出了：记下原因，外壳据此显示“断开重连中”并按退避重启（R147）。
                let requested = s.as_ref().is_some_and(|daemon| daemon.signal.is_none());
                if let (Ok(mut last), false) = (LAST_EXIT.lock(), requested) {
                    *last = Some(match &result {
                        Ok(()) => "核心运行时意外停止".to_string(),
                        Err(e) => e.clone(),
                    });
                }
                #[cfg(target_os = "android")]
                {
                    let _ = nexus_cli::retire_android_owner_runtime();
                    egress::android_jni::clear();
                }
                *s = None;
            }
            if let (Err(error), Some((generation, service))) = (result, activation) {
                service.capture_start_failed(generation, &error);
            }
        })
    {
        #[cfg(target_os = "android")]
        {
            let _ = nexus_cli::retire_android_owner_runtime();
            egress::android_jni::clear();
        }
        *stop = None;
        return Err(format!("无法启动线程：{e}"));
    }
    Ok(())
}

/// 把 Android 连接配置（R298）与自动化 override 转成传输层启动参数。
/// `connection_json` 为 null/空串按 publicFallbackOnly 处理；非空非法 JSON 直接拒绝。
pub fn start_transport(
    relay_override: Option<&str>,
    rendezvous_override: Option<&str>,
    connection_json: Option<&str>,
    discovery: bool,
) -> Result<(nexus_fabric_iroh::Config, Vec<String>), String> {
    use nexus_core_proto::connection_settings::{
        normalize_relay_candidate, normalize_rendezvous_candidate, ConnectionSettings,
    };
    let settings = match connection_json {
        None | Some("") => ConnectionSettings::public_fallback_only(),
        Some(text) => ConnectionSettings::from_json(text)
            .map_err(|e| format!("连接设置不合法：{e}"))?,
    };
    let relays = match relay_override {
        None => settings.effective_relays(),
        Some("default") => vec!["default".to_string()],
        Some("disabled") => vec!["disabled".to_string()],
        Some(url) => vec![normalize_relay_candidate(url)
            .map_err(|e| format!("中继覆盖地址不合法：{e}"))?],
    };
    let rendezvous = match rendezvous_override {
        None => settings.effective_rendezvous(),
        Some("default") => vec!["default".to_string()],
        Some("disabled") => vec!["disabled".to_string()],
        Some(url) => vec![normalize_rendezvous_candidate(url)
            .map_err(|e| format!("碰头覆盖地址不合法：{e}"))?],
    };
    let relay_public_fallback = match relay_override {
        None => settings.relay_public_fallback,
        Some("default") => true,
        Some(_) => false,
    };
    let mut config = daemon::transport_config_with_public_fallback(
        false,
        &relays,
        !discovery,
        relay_public_fallback,
        None,
    )?;
    let mut extra_rendezvous = Vec::new();
    if let Some((main, extra)) = daemon::parse_rendezvous(&rendezvous)? {
        config.rendezvous = main;
        extra_rendezvous = extra;
    }
    config.scheduling = true;
    Ok((config, extra_rendezvous))
}

/// 应用启动参数里的碰头服务（M11.2）：`None` 表示沿用默认（跟随 discovery）。
pub fn rendezvous_override(text: &str) -> Option<Option<String>> {
    match text.trim() {
        "" | "default" => None,
        "disabled" => Some(None),
        url => Some(Some(url.to_string())),
    }
}

/// 应用进程没有终端：核心的日志（标准错误）写到数据目录里的 daemon.log。
/// 数据目录里有 trace 文件时，各个库的调试日志也写进去（排查用）。
fn redirect_stderr(path: &std::path::Path) {
    use std::os::fd::AsRawFd;
    if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        // SAFETY: 把一个打开的文件复制到描述符 2；f 随后关闭不影响复制出的描述符。
        unsafe {
            libc::dup2(f.as_raw_fd(), 2);
        }
    }
    if std::env::var_os("NEXUS_TRACE").is_some() || path.with_file_name("trace").exists() {
        let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(log::LevelFilter::Trace));
    }
}

struct StderrLog;

impl log::Log for StderrLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        eprintln!("{} {}: {}", r.level(), r.target(), r.args());
    }
    fn flush(&self) {}
}

/// 停止常驻程序，退出运行时后释放 VPN 网卡。
pub fn stop() {
    // 手机上打开服务时起的本机回环端口也跟着关掉（R209）。
    local_forward::stop_all();
    if let Ok(mut s) = STOP.lock() {
        #[cfg(target_os = "android")]
        if nexus_cli::retire_android_owner_runtime().is_ok() {
            eprintln!("TASK_OWNER_LIFECYCLE_RETIRED");
        }
        if let Some(tx) = s.as_mut().and_then(|daemon| daemon.signal.take()) {
            let _ = tx.send(());
        }
    }
}

/// 应用界面刷新一次（M11.2，R79）：经数据目录里的控制套接字问核心，返回 [`nexus_cli::app::Screen`] 的 JSON。
/// `held` 是上次返回的加入码（`Screen::Joining` 的 JSON，没有时为空串），`renew` 要求换一个加入码。
pub fn screen_json(data_dir: &std::path::Path, held: &str, renew: bool, now_ms: u64) -> String {
    use nexus_cli::app::{refresh, Screen};
    let held = match serde_json::from_str::<Screen>(held) {
        Ok(Screen::Joining(view)) => Some(view),
        _ => None,
    };
    let ctl = nexus_cli::UnixCtl::new(data_dir, None);
    let screen = match mobile_power::shared_runtime() {
        Ok(rt) => rt.block_on(async {
            // 核心卡住时界面不能跟着卡住。
            tokio::time::timeout(std::time::Duration::from_secs(15), refresh(&ctl, held, renew, now_ms))
                .await
                .unwrap_or(Screen::Failed { message: "核心没有回应".into() })
        }),
        Err(e) => Screen::Failed { message: e },
    };
    serde_json::to_string(&screen).unwrap_or_default()
}

fn string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn optional_string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    if s.as_raw().is_null() {
        None
    } else {
        Some(string(env, s))
    }
}

fn app_router(env: &mut JNIEnv, service: &JObject, strict: bool) -> jni::errors::Result<AppRouter> {
    let vm = env.get_java_vm()?;
    let service = env.new_global_ref(service)?;
    Ok(Arc::new(move |protocol, src, dst| {
        let fallback = || (!strict).then_some(TunRouting::FullCapture);
        let Ok(mut env) = vm.attach_current_thread() else {
            return fallback();
        };
        let result = env.with_local_frame(8, |env| -> jni::errors::Result<Option<TunRouting>> {
            let src_ip = env.new_string(src.ip().to_string())?;
            let dst_ip = env.new_string(dst.ip().to_string())?;
            let result = env
                .call_method(
                    service.as_obj(),
                    "routeForConnection",
                    "(ILjava/lang/String;ILjava/lang/String;I)[Ljava/lang/String;",
                    &[
                        JValue::Int(protocol.into()),
                        JValue::Object(src_ip.as_ref()),
                        JValue::Int(src.port().into()),
                        JValue::Object(dst_ip.as_ref()),
                        JValue::Int(dst.port().into()),
                    ],
                )?
                .l()?;
            if result.is_null() {
                return Ok(fallback());
            }
            let classification = JObjectArray::from(result);
            let route_string = JString::from(env.get_object_array_element(&classification, 0)?);
            let package_string = JString::from(env.get_object_array_element(&classification, 1)?);
            let app_id = if package_string.is_null() {
                None
            } else {
                Some(env.get_string(&package_string)?.into())
            };
            let route: String = env.get_string(&route_string)?.into();
            let outbound = if route.is_empty() {
                None
            } else if let Some(device) = route.strip_prefix("exit:").filter(|s| !s.is_empty()) {
                Some(Outbound::Exit(device.into()))
            } else if let Some(address) = route
                .strip_prefix("socks5:")
                .filter(|s| Target::parse(s).is_some_and(|target| target.port != 0))
            {
                Some(Outbound::Socks5(address.into()))
            } else {
                return Ok(fallback());
            };
            if !strict && app_id.is_none() && outbound.is_none() {
                return Ok(Some(TunRouting::FullCapture));
            }
            Ok(Some(TunRouting::Application { outbound, app_id }))
        });
        if result.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        result.ok().flatten().or_else(fallback)
    }))
}

fn traffic_observer(env: &mut JNIEnv, service: &JObject) -> jni::errors::Result<TrafficObserver> {
    let vm = env.get_java_vm()?;
    let service = env.new_global_ref(service)?;
    Ok(Box::new(move || {
        if let Ok(mut env) = vm.attach_current_thread() {
            if env
                .call_method(service.as_obj(), "onTunTraffic", "()V", &[])
                .is_err()
                && env.exception_check().unwrap_or(false)
            {
                let _ = env.exception_clear();
            }
        }
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeStart(
    mut env: JNIEnv,
    _this: JObject,
    data_dir: JString,
    name: JString,
    tun_fd: jint,
    relay_override: JString,
    rendezvous_override: JString,
    connection_json: JString,
    discovery: jboolean,
    power_mode: JString,
    full_capture: jboolean,
    strict_app_mode: jboolean,
    adaptive_cellular: jboolean,
    activation_generation: jlong,
    native_lib_dir: JString,
) -> jint {
    #[cfg(target_os = "android")]
    {
        static INIT_CTX: std::sync::Once = std::sync::Once::new();
        INIT_CTX.call_once(|| {
            let ctx = env
                .call_method(&_this, "getApplicationContext", "()Landroid/content/Context;", &[])
                .ok()
                .and_then(|v| v.l().ok())
                .unwrap_or_else(|| env.new_local_ref(&_this).unwrap());
            if let (Ok(vm), Ok(global)) = (env.get_java_vm(), env.new_global_ref(ctx)) {
                let vm_ptr = vm.get_java_vm_pointer().cast();
                let ctx_ptr = global.as_raw().cast();
                std::mem::forget(global);
                // SAFETY: Android 上只初始化一次，vm 与 Application Context 的全局引用在进程生命周期内有效。
                unsafe { ndk_context::initialize_android_context(vm_ptr, ctx_ptr) };
            }
        });
    }
    let (data_dir, name) = (string(&mut env, &data_dir), string(&mut env, &name));
    let relay_override = optional_string(&mut env, &relay_override);
    let rendezvous_override = optional_string(&mut env, &rendezvous_override);
    let connection_json = optional_string(&mut env, &connection_json);
    let power_mode = mobile_power::parse_legacy_power_mode(&string(&mut env, &power_mode));
    let native_lib_dir = string(&mut env, &native_lib_dir);
    if !native_lib_dir.trim().is_empty() {
        nexus_cli::proxy_engine::set_native_lib_dir(PathBuf::from(native_lib_dir.trim()));
    }
    // SAFETY: Java passes ownership of its open VPN descriptor via detachFd().
    let tun_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    let observers = (|| -> jni::errors::Result<_> {
        let router = if full_capture != 0 {
            Some(app_router(&mut env, &_this, strict_app_mode != 0)?)
        } else {
            None
        };
        let traffic = (adaptive_cellular != 0)
            .then(|| traffic_observer(&mut env, &_this))
            .transpose()?;
        let (platform, service) = managed_platform::platform(&mut env, &_this)?;
        Ok(StartAdapters {
            router,
            traffic,
            platform,
            activation: (activation_generation > 0).then_some((activation_generation, service)),
            #[cfg(target_os = "android")]
            egress: egress::android_jni::Providers::new(&mut env, &_this)?,
        })
    })();
    let observers = match observers {
        Ok(observers) => observers,
        Err(e) => {
            let _ = env.throw_new("java/lang/IllegalStateException", e.to_string());
            return -1;
        }
    };
    match start(
        data_dir.into(),
        name,
        tun_fd,
        StartNetwork { relay_override, rendezvous_override, connection_json, discovery: discovery != 0, power_mode },
        observers,
    ) {
        Ok(()) => 0,
        Err(e) => {
            let _ = env.throw_new("java/lang/IllegalStateException", e);
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeStop(_env: JNIEnv, _class: JClass) {
    stop();
}

// Lifecycle-only JNI; no request bytes or caller-supplied identity.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeRetireTaskOwner(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    #[cfg(target_os = "android")]
    {
        STOP.lock().is_ok_and(|s| s.is_none() && nexus_cli::retire_android_owner_runtime().is_ok()) as jboolean
    }
    #[cfg(not(target_os = "android"))]
    {
        0
    }
}

/// 核心运行时现在的状况（R147）。
pub fn runtime_state() -> vpn_state::Runtime {
    let (present, pending) = match STOP.lock() {
        Ok(s) => (s.is_some(), s.as_ref().is_some_and(|daemon| daemon.signal.is_some())),
        Err(_) => (false, false),
    };
    let last = LAST_EXIT.lock().ok().and_then(|l| l.clone());
    vpn_state::runtime_from(present, pending, last.as_deref())
}

/// 只读的 VPN 状态查询（R147）：`facts` 是外壳的 [`vpn_state::ShellFacts`] JSON；
/// 只在运行时在跑时经控制套接字发只读的 `List`（3 秒超时），不会生成加入码，也不写数据目录。
/// 状态刷新问本机核心的超时：本机状态不联网，应当立即回应。
const STATUS_LOCAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// 状态刷新读本地缓存设备列表的超时（R281）：`CachedList` 不探测，正常立即回应；
/// 给 3 秒只是状态刷新问本机控制通道的兜底，不再承担逐台探测的 5 秒 × N。
const STATUS_LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

pub fn vpn_status_json(data_dir: &std::path::Path, facts: &str) -> String {
    let facts: vpn_state::ShellFacts = match serde_json::from_str(facts) {
        Ok(facts) => facts,
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("外壳状态不合法：{e}") }).to_string(),
    };
    let runtime = runtime_state();
    let core = if facts.service_active && runtime == vpn_state::Runtime::Running && data_dir.exists() {
        // 先问本机（不联网，立即回应）：核心在不在、入没入网。再读本地缓存设备列表（R281：
        // `CachedList` 不逐台探测，不因离线设备等满 5 秒 × N；缓存只在显式探测时写入，
        // 没有后台探测源；无活跃连接时正向探测缓存 5 分钟过期；明确拒绝优先。
        // 在线数写“约”，零在线/逐台离线文案写“暂未看到/暂未在线”，不对陈旧或空缓存断言全部离线）。
        // 全台探测只在用户打开 App 界面或显式命令（`CtlRequest::List`）时发生。
        match ctl_request_timeout(data_dir, nexus_wire::CtlRequest::Status, STATUS_LOCAL_TIMEOUT) {
            Ok(nexus_wire::CtlResponse::Status(local)) if local.role.is_none() => vpn_state::core_from_status(&local, None),
            Ok(nexus_wire::CtlResponse::Status(local)) => {
                let core = match ctl_request_timeout(data_dir, nexus_wire::CtlRequest::CachedList, STATUS_LIST_TIMEOUT) {
                    Ok(nexus_wire::CtlResponse::List(entries)) => vpn_state::core_from_status(&local, Some(&entries)),
                    _ => vpn_state::core_from_status(&local, None),
                };
                // 其他设备都说本机不在名册里：本机身份已失效（R181）。
                vpn_state::with_eviction(core, vpn_state::rejected_by_roster(&nexus_fabric::diag::recent_in_memory()))
            }
            Ok(nexus_wire::CtlResponse::Error(e)) => vpn_state::Core::Failed(e.message),
            Ok(_) => vpn_state::Core::Failed("核心的回应无法理解".into()),
            Err(_) => vpn_state::Core::Unreachable,
        }
    } else {
        vpn_state::Core::Unreachable
    };
    let proxy = if facts.proxy_engine && facts.service_active { proxy_current_route(data_dir) } else { None };
    let view = vpn_state::view_with_proxy(&facts, &runtime, &core, proxy.as_ref());
    if facts.prev_state != Some(view.state) {
        nexus_fabric::diag::emit("vpn.state", vpn_state::transition_fields(&facts, &runtime, &core, &view));
    }
    serde_json::to_string(&view).unwrap_or_else(|_| "{}".into())
}

/// 问本机代理引擎当前实际走的节点（R187），给常驻通知用。引擎没在跑或回应慢时不等，返回 `None`。
fn proxy_current_route(data_dir: &std::path::Path) -> Option<nexus_cli::proxy_engine::CurrentRoute> {
    let rt = mobile_power::shared_runtime().ok()?;
    rt.block_on(nexus_cli::proxy_engine::current_route(data_dir, PROXY_ROUTE_TIMEOUT)).ok().flatten()
}

/// 常驻通知查询代理节点最多等多久（本机回环，正常几毫秒）。
const PROXY_ROUTE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

/// 诊断日志页（R174）要的核心部分：最近一小时每台对端的断开摘要、崩溃次数、最近的核心事件（给人看的行）。
pub fn diag_summary_json(data_dir: &std::path::Path, now_ms: u64, limit: usize) -> String {
    use nexus_fabric::diag;
    let path = data_dir.join(diag::FILE_NAME);
    let events = diag::read(&path, 5000);
    let since = now_ms.saturating_sub(60 * 60 * 1000);
    let drops: Vec<_> = diag::summarize_drops(&events, since)
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "peer": p.peer, "drops": p.drops, "shortest_ms": p.shortest_ms,
                "last_reason": p.last_reason, "last_t": p.last_t,
            })
        })
        .collect();
    let panics = events.iter().filter(|e| e.kind == "panic" && e.t >= since).count();
    let recent: Vec<_> = events
        .iter()
        .rev()
        .take(limit)
        .map(|e| serde_json::json!({ "t": e.t, "src": e.src, "kind": e.kind, "text": e.human() }))
        .collect();
    serde_json::json!({ "ok": true, "path": path.display().to_string(), "drops": drops, "panics": panics, "recent": recent }).to_string()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDiagSummary(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    now_ms: jlong,
    limit: jint,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = diag_summary_json(std::path::Path::new(&dir), now_ms.max(0) as u64, limit.max(0) as usize);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// 策略到达提示与生效版本横幅（R153）：`memory` 是上次返回的 `memory`（第一次为空串），`enabled` 是首页的提醒开关。
/// 只读：经控制套接字问一次 `ManagedPolicyStatus`（3 秒超时）。
pub fn policy_notice_json(data_dir: &std::path::Path, memory: &str, enabled: bool) -> String {
    let memory: policy_notice::Memory = serde_json::from_str(memory).unwrap_or_default();
    match ctl_request_timeout(data_dir, nexus_wire::CtlRequest::ManagedPolicyStatus, std::time::Duration::from_secs(3)) {
        Ok(nexus_wire::CtlResponse::ManagedPolicyStatus(status)) => {
            let plan = policy_notice::plan(&status, &memory, enabled);
            serde_json::json!({ "ok": true, "plan": plan }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(_) => serde_json::json!({ "ok": false, "error": "核心的回应无法理解" }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePolicyNotice(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    memory: JString,
    enabled: jboolean,
) -> jstring {
    let (dir, memory) = (string(&mut env, &data_dir), string(&mut env, &memory));
    let json = policy_notice_json(std::path::Path::new(&dir), &memory, enabled != 0);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// 运行时是否还在（R147）：外壳重启运行时前再确认一次，避免重复启动。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeRuntimeAlive(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    STOP.lock().is_ok_and(|s| s.is_some()) as jboolean
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeVpnStatus(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    facts: JString,
) -> jstring {
    let (dir, facts) = (string(&mut env, &data_dir), string(&mut env, &facts));
    let json = vpn_status_json(std::path::Path::new(&dir), &facts);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// 下拉快捷开关（R251）：外壳事实 JSON → 图块样子与点按动作 JSON。纯计算，不碰网络与文件。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeQuickTile(
    mut env: JNIEnv,
    _class: JClass,
    facts: JString,
) -> jstring {
    let facts = string(&mut env, &facts);
    env.new_string(quick_tile::tile_view_json(&facts)).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// 要不要自动启动 VPN（R147）：`trigger` 是 user / always_on / sticky / boot / upgrade；`pref` 是 `VPN_ENABLED`，
/// 没写过时为 -1，否则 0 / 1。不认识的触发不启动。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeShouldAutoStart(
    mut env: JNIEnv,
    _class: JClass,
    trigger: JString,
    pref: jint,
) -> jboolean {
    let trigger = string(&mut env, &trigger);
    let pref = if pref < 0 { None } else { Some(pref != 0) };
    vpn_state::StartTrigger::parse(&trigger).is_some_and(|t| vpn_state::should_auto_start(t, pref)) as jboolean
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeStopping(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    STOP.lock()
        .is_ok_and(|s| s.as_ref().is_some_and(|daemon| daemon.signal.is_none())) as jboolean
}

/// Clear the stored capture override after an explicit local rebuild request.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeResetManagedCapture(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) {
    let data_dir = string(&mut env, &data_dir);
    let reset = (|| -> std::io::Result<()> {
        let stop = STOP.lock().map_err(|_| std::io::Error::other("状态损坏"))?;
        if stop.is_some() {
            return Err(std::io::Error::other("VPN 仍在运行"));
        }
        let system = nexus_sys_real::RealSystem::new(std::path::Path::new(&data_dir))?;
        nexus_runtime::reset_managed_android_capture(&system)
    })();
    if let Err(e) = reset {
        let _ = env.throw_new("java/lang/IllegalStateException", format!("无法切换回本机 VPN 接管设置：{e}"));
    }
}

/// Read the persisted capture plan before the Android VPN forwards traffic.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeManagedCapturePlan(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    allow_activation: jboolean,
) -> jstring {
    let data_dir = string(&mut env, &data_dir);
    let plan = nexus_sys_real::RealSystem::new(std::path::Path::new(&data_dir))
        .and_then(|system| nexus_runtime::managed_android_capture_plan(&system, allow_activation != 0))
        .and_then(|plan| serde_json::to_string(&plan).map_err(std::io::Error::other));
    match plan {
        Ok(plan) => match env.new_string(plan) {
            Ok(plan) => plan.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(e) => {
            let _ = env.throw_new("java/lang/IllegalStateException", format!("无法读取 VPN 接管计划：{e}"));
            std::ptr::null_mut()
        }
    }
}

/// Read the currently committed managed policy before establishing a new Android TUN.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeManagedCapturePackages(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jobjectArray {
    let data_dir = string(&mut env, &data_dir);
    let packages = nexus_sys_real::RealSystem::new(std::path::Path::new(&data_dir))
        .and_then(|system| nexus_runtime::managed_android_capture(&system));
    let packages = match packages {
        Ok(packages) => packages,
        Err(e) => {
            let _ = env.throw_new("java/lang/IllegalStateException", format!("无法读取受管应用：{e}"));
            return std::ptr::null_mut();
        }
    };
    let result = (|| -> jni::errors::Result<JObjectArray> {
        let apps = env.new_object_array(packages.len() as i32, "java/lang/String", JObject::null())?;
        for (index, name) in packages.into_iter().enumerate() {
            let name = env.auto_local(env.new_string(name)?);
            env.set_object_array_element(&apps, index as i32, &name)?;
        }
        Ok(apps)
    })();
    match result {
        Ok(apps) => apps.into_raw(),
        Err(e) => {
            if !env.exception_check().unwrap_or(true) {
                let _ = env.throw_new("java/lang/IllegalStateException", e.to_string());
            }
            std::ptr::null_mut()
        }
    }
}

/// 系统的网络变化时（M11.4）：应用把当前每个网络的接口名和是否计费交过来，下一次查看接口（5 秒内）时生效。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusVpnService_nativeSetNetworks(
    mut env: JNIEnv,
    _class: JClass,
    names: JObjectArray,
    metered: JBooleanArray,
) {
    let n = env.get_array_length(&names).unwrap_or(0).max(0) as usize;
    let mut flags = vec![0 as jboolean; n];
    if env.get_boolean_array_region(&metered, 0, &mut flags).is_err() {
        return;
    }
    let mut list = Vec::with_capacity(n);
    for (i, m) in flags.iter().enumerate() {
        let Ok(obj) = env.get_object_array_element(&names, i as i32) else { return };
        let name = string(&mut env, &JString::from(obj));
        if !name.is_empty() {
            list.push((name, *m != 0));
        }
    }
    nexus_fabric_iroh::set_system_networks(list);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeScreen(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    held: JString,
    renew: jboolean,
    now_ms: jlong,
) -> jstring {
    let (data_dir, held) = (string(&mut env, &data_dir), string(&mut env, &held));
    let json = screen_json(std::path::Path::new(&data_dir), &held, renew != 0, now_ms.max(0) as u64);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}


/// R281：通知运行中的核心切换电源模式档位（探测退避与自动转接 tick 即时生效；
/// 传输层心跳在下次运行时启动/重连生效）。核心未运行或切换失败返回 false，外壳记录原因。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSetPowerMode(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    power_mode: JString,
) -> jboolean {
    let dir = string(&mut env, &data_dir);
    let mode = mobile_power::normalize_ctl_power_mode(&string(&mut env, &power_mode));
    if dir.trim().is_empty() {
        return jboolean::from(false);
    }
    let result = ctl_request_timeout(
        std::path::Path::new(dir.trim()),
        nexus_wire::CtlRequest::SetPowerMode { mode },
        std::time::Duration::from_secs(2),
    );
    jboolean::from(matches!(result, Ok(nexus_wire::CtlResponse::Ok)))
}

/// N2 电源模式查询：判断当前模式在有 Wi-Fi 时是否需要主动请求蜂窝网络。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeShouldKeepCellular(
    mut env: JNIEnv,
    _class: JClass,
    power_mode: JString,
) -> jboolean {
    let mode_str = string(&mut env, &power_mode);
    jboolean::from(mobile_power::should_keep_cellular(&mode_str))
}

/// N1 应用绕过列表归一化：返回按换行分隔的最终 `disallowed_packages`（强制包含自身包名防 VPN 环路）。
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeEffectiveBypass(
    mut env: JNIEnv,
    _class: JClass,
    self_pkg: JString,
    raw_lines: JString,
) -> jstring {
    let self_pkg = string(&mut env, &self_pkg);
    let raw = string(&mut env, &raw_lines);
    let policy = nexus_net_core::app_policy::AppPolicy::parse_lines(&raw);
    let joined = policy.effective_disallowed_packages(&self_pkg).join("
");
    env.new_string(joined).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}



/// 将底层 OS errno 转为可读中文提示，同时保留精简技术细节（C-3）。
fn format_core_connect_error(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("os error 13") || lower.contains("permission denied") {
        format!("核心连接权限不足，请检查应用安装来源与运行权限（详情：{raw}）")
    } else if lower.contains("os error 111") || lower.contains("connection refused") {
        format!("核心服务未启动，请先开启 VPN 或稍后重试（详情：{raw}）")
    } else if lower.contains("os error 2") || lower.contains("no such file") {
        format!("核心控制通道尚未就绪，请先开启 VPN（详情：{raw}）")
    } else {
        format!("无法连接核心：{raw}")
    }
}

fn ctl_request_sync(data_dir: &std::path::Path, req: nexus_wire::CtlRequest) -> Result<nexus_wire::CtlResponse, String> {
    ctl_request_timeout(data_dir, req, std::time::Duration::from_secs(10))
}

fn ctl_request_timeout(
    data_dir: &std::path::Path,
    req: nexus_wire::CtlRequest,
    timeout: std::time::Duration,
) -> Result<nexus_wire::CtlResponse, String> {
    let ctl = nexus_cli::UnixCtl::new(data_dir, None);
    let rt = mobile_power::shared_runtime()?;
    rt.block_on(async {
        tokio::time::timeout(timeout, nexus_cli::call(&ctl, req))
            .await
            .map_err(|_| "核心没有回应（请确认 VPN 已启动）".to_string())?
            .map_err(|e| format_core_connect_error(&e.to_string()))
    })
}

/// 首页「测速」（R196）：对 `device`（空串为自动选在线、往返最小的设备）各测下载、上传 `seconds` 秒。
/// 返回 `{ok, device, path, path_label, rtt_ms, down_mbps, up_mbps, down_bytes, down_ms, up_bytes, up_ms}` 或 `{ok:false, error}`。
pub fn speed_test_json(data_dir: &std::path::Path, device: &str, seconds: u32) -> String {
    let device = device.trim();
    let req = nexus_wire::CtlRequest::SpeedTest {
        device: (!device.is_empty()).then(|| device.to_string()),
        seconds,
    };
    // 两个方向各 `seconds` 秒，加上选设备、建连和收尾。
    let secs = if seconds == 0 { nexus_wire::SPEED_TEST_DEFAULT_SECS } else { seconds.min(10) };
    let timeout = std::time::Duration::from_secs(u64::from(secs) * 2 + 10);
    match ctl_request_timeout(data_dir, req, timeout) {
        Ok(nexus_wire::CtlResponse::SpeedTest(r)) => speed_report_json(&r).to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(_) => serde_json::json!({ "ok": false, "error": "核心的回应无法理解" }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn speed_report_json(r: &nexus_wire::SpeedTestReport) -> serde_json::Value {
    let (path, label) = match r.path {
        Some(nexus_core_proto::PathKind::Direct) => (Some("direct"), Some("直连")),
        Some(nexus_core_proto::PathKind::Relay) => (Some("relay"), Some("中继")),
        None => (None, None),
    };
    serde_json::json!({
        "ok": true,
        "device": r.device,
        "path": path,
        "path_label": label,
        "rtt_ms": r.rtt_ms,
        "down_mbps": r.down_mbps(),
        "up_mbps": r.up_mbps(),
        "down_bytes": r.down_bytes,
        "down_ms": r.down_ms,
        "up_bytes": r.up_bytes,
        "up_ms": r.up_ms,
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSpeedTest(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    device: JString,
    seconds: jint,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let device = string(&mut env, &device);
    let json = speed_test_json(std::path::Path::new(&dir), &device, seconds.max(0) as u32);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn route_list_json(data_dir: &std::path::Path) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::RouteList) {
        Ok(nexus_wire::CtlResponse::Routes(rules)) => {
            let items: Vec<serde_json::Value> = rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    serde_json::json!({
                        "index": i + 1,
                        "match": r.matcher.to_string(),
                        "outbound": r.outbound.to_string(),
                    })
                })
                .collect();
            serde_json::json!({ "ok": true, "rules": items }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn route_import_json(
    data_dir: &std::path::Path,
    yaml: &str,
    via_exit: &str,
    socks5: &str,
    replace: bool,
    dry_run: bool,
) -> String {
    let opts = nexus_net_core::import::ImportOptions {
        default_exit: (!via_exit.trim().is_empty()).then(|| via_exit.trim().to_string()),
        default_socks5: (!socks5.trim().is_empty()).then(|| socks5.trim().to_string()),
    };
    let report = nexus_net_core::import::parse_clash_rules(yaml, &opts);
    let pre_audit = nexus_net_core::route::audit_rules(&report.imported);
    if dry_run {
        return serde_json::json!({
            "ok": true,
            "dry_run": true,
            "imported_count": report.imported.len(),
            "skipped": report.skipped,
            "notes": report.notes,
            "audit": pre_audit,
        })
        .to_string();
    }
    match ctl_request_sync(
        data_dir,
        nexus_wire::CtlRequest::RouteImport { rules: report.imported, replace },
    ) {
        Ok(nexus_wire::CtlResponse::RouteImported { total, audit }) => serde_json::json!({
            "ok": true,
            "dry_run": false,
            "total": total,
            "skipped": report.skipped,
            "notes": report.notes,
            "audit": audit,
        })
        .to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn route_rollback_json(data_dir: &std::path::Path) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::RouteRollback) {
        Ok(nexus_wire::CtlResponse::Ok) => serde_json::json!({ "ok": true }).to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn route_rm_json(data_dir: &std::path::Path, index: u32) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::RouteRm { index }) {
        Ok(nexus_wire::CtlResponse::Ok) => serde_json::json!({ "ok": true }).to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn route_explain_json(data_dir: &std::path::Path, target: &str) -> String {
    let trimmed = target.trim();
    let normalized = if trimmed.contains(':') { trimmed.to_string() } else { format!("{trimmed}:443") };
    if nexus_net_core::Target::parse(&normalized).is_none() {
        return serde_json::json!({ "ok": false, "error": format!("目标格式不合法：{trimmed}（示例：claude.ai:443）") }).to_string();
    }
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::RouteExplain { target: normalized.clone() }) {
        Ok(nexus_wire::CtlResponse::Explained(exp)) => {
            let summary = match exp {
                nexus_wire::RouteExplanation::Service { device, service } => {
                    format!("目标 {normalized} → Nexus 私有服务 {device}/{service}")
                }
                nexus_wire::RouteExplanation::BadInternalName => {
                    format!("目标 {normalized} → 非法的 .internal 名字（应为 <服务>.<设备>.internal 或 <设备>.internal）")
                }
                // R159：设备地址，按端口组说明放行或拒绝的原因。
                ref e @ nexus_wire::RouteExplanation::Device { .. } => {
                    format!("目标 {}", nexus_runtime::port_groups::explain_text(&normalized, e).unwrap_or_default())
                }
                nexus_wire::RouteExplanation::Rule { index, rule } => {
                    format!("目标 {normalized} → 命中第 {index} 条规则（{}）→ {}", rule.matcher, rule.outbound)
                }
                nexus_wire::RouteExplanation::Default { outbound } => {
                    format!("目标 {normalized} → 未命中规则，走默认动作：{outbound}")
                }
                nexus_wire::RouteExplanation::Unified { index, outbound } => match index {
                    Some(i) => format!("目标 {normalized} → {outbound}（统一分流第 {i} 条）"),
                    None => format!("目标 {normalized} → {outbound}（统一分流终止 MATCH）"),
                },
                // 这里的请求不带应用，按理不会回这两种；照实显示。
                nexus_wire::RouteExplanation::AppDomain { app, index, rule, .. } => {
                    format!("目标 {normalized} → {}（{app} 的应用规则第 {index} 条：{}）", rule.outbound, rule.matcher)
                }
                nexus_wire::RouteExplanation::AppDefault { app, outbound, .. } => {
                    format!("目标 {normalized} → {outbound}（{app} 的整体出口）")
                }
            };
            serde_json::json!({ "ok": true, "summary": summary }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

fn route_audit_json(data_dir: &std::path::Path) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::RouteAudit) {
        Ok(nexus_wire::CtlResponse::RouteAudit(audit)) => {
            serde_json::json!({ "ok": true, "clean": audit.is_clean(), "issues": audit.issues }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

// ---- 随需审批（M12.3）：通知栏里的审批单。 ----

/// 一张审批单在通知栏里的样子：`key` 是 `<设备>/<单号>`，用作通知的标签。
/// 需本人签名的审批单（R137）：通知上的按钮打开生物识别确认，而不是直接裁决。
fn signed_approval_notice(v: &nexus_wire::ApprovalInfoV2) -> serde_json::Value {
    let mut n = approval_notice(&v.info);
    // R141：手机传感器的审批单写明要采集什么，只有单次放行与拒绝。
    sensors::decorate_notice(&mut n, &v.info);
    if let Some(sig) = &v.signature {
        n["signed"] = serde_json::json!(true);
        n["max_ttl_ms"] = serde_json::json!(sig.max_ttl_ms);
        n["title"] = serde_json::json!(format!("需本人签名：{} 想在 {} 上 {}", v.info.agent_label, v.info.node, v.info.capability));
    }
    n
}

fn approval_notice(a: &nexus_wire::ApprovalInfo) -> serde_json::Value {
    let mut text = if a.detail.is_empty() { a.resource.clone() } else { a.detail.clone() };
    text.push('\n');
    text.push_str(&match &a.reason {
        Some(r) => format!("理由：{r}"),
        None => "未说明原因".to_string(),
    });
    text.push_str(&format!("\n经 {}；没人裁决时到期自动拒绝", a.via));
    serde_json::json!({
        "key": format!("{}/{}", a.node, a.id),
        "node": a.node,
        "id": a.id,
        "title": format!("{} 想在 {} 上 {}", a.agent_label, a.node, a.capability),
        "text": text,
        "deadline_ms": a.deadline.0,
    })
}

/// agent 提给本人的问题在通知栏里的样子（R139）：只提示有问题待答，点开到管理页「agent 提问」回答。
/// 通知上没有回答按钮，`question` 为真。
fn question_notice(q: &nexus_wire::QuestionInfo) -> serde_json::Value {
    let kind = match q.spec.kind {
        nexus_core_proto::question::QuestionKind::Confirm => "确认",
        nexus_core_proto::question::QuestionKind::Single => "单选",
        nexus_core_proto::question::QuestionKind::Multi => "多选",
        nexus_core_proto::question::QuestionKind::Text => "短文本",
    };
    let mut text = q.spec.prompt.clone();
    text.push_str(&format!("\n{kind}题；点开在管理页回答，没人回答时 agent 收到 timeout"));
    serde_json::json!({
        "key": format!("{}/q/{}", q.node, q.id),
        "node": q.node,
        "id": q.id,
        "question": true,
        "title": format!("{} 在 {} 上有问题要问你", q.agent_label, q.node),
        "text": text,
        "deadline_ms": q.deadline.0,
    })
}

fn approval_list_json(data_dir: &std::path::Path) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::ApprovalListV2 { node: None }) {
        Ok(nexus_wire::CtlResponse::ApprovalsV2 { approvals, unreachable }) => {
            let mut items: Vec<serde_json::Value> = approvals.iter().map(signed_approval_notice).collect();
            // R139：同一通知通道里提示有问题待答；常驻程序较旧、不认识问题时略过。
            if let Ok(nexus_wire::CtlResponse::Questions { questions, .. }) =
                ctl_request_sync(data_dir, nexus_wire::CtlRequest::QuestionList { node: None })
            {
                items.extend(questions.iter().map(question_notice));
            }
            serde_json::json!({ "ok": true, "approvals": items, "unreachable": unreachable }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// 通知按钮对应的裁决：`once`、`ttl`（`ttl_ms` 毫秒）、`deny`（`note` 为说明，可为空）。
fn approval_decision(kind: &str, ttl_ms: u64, note: &str) -> Result<nexus_core_proto::approval::Decision, String> {
    use nexus_core_proto::approval::Decision;
    match kind {
        "once" => Ok(Decision::Once),
        "ttl" => Ok(Decision::Ttl { ttl_ms }),
        "deny" => Ok(Decision::Deny { note: note.trim().to_string() }),
        other => Err(format!("不认识的裁决 {other}")),
    }
}

fn approval_decide_json(data_dir: &std::path::Path, node: &str, id: &str, kind: &str, ttl_ms: u64, note: &str) -> String {
    let decision = match approval_decision(kind, ttl_ms, note) {
        Ok(d) => d,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let req = nexus_wire::CtlRequest::ApprovalDecide { node: Some(node.to_string()), id: id.to_string(), decision };
    match ctl_request_sync(data_dir, req) {
        Ok(nexus_wire::CtlResponse::ApprovalDecided { outcome, .. }) => {
            serde_json::json!({ "ok": true, "outcome": outcome.kind() }).to_string()
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeApprovalList(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = approval_list_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeApprovalDecide(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    node: JString,
    id: JString,
    kind: JString,
    ttl_ms: jlong,
    note: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let (node, id, kind, note) = (string(&mut env, &node), string(&mut env, &id), string(&mut env, &kind), string(&mut env, &note));
    let json = approval_decide_json(std::path::Path::new(&dir), &node, &id, &kind, ttl_ms.max(0) as u64, &note);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteList(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = route_list_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteImport(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    yaml: JString,
    via_exit: JString,
    socks5: JString,
    replace: jboolean,
    dry_run: jboolean,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let yaml = string(&mut env, &yaml);
    let via_exit = string(&mut env, &via_exit);
    let socks5 = string(&mut env, &socks5);
    let json = route_import_json(std::path::Path::new(&dir), &yaml, &via_exit, &socks5, replace != 0, dry_run != 0);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteRollback(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = route_rollback_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteRm(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    index: jint,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = route_rm_json(std::path::Path::new(&dir), index.max(0) as u32);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteExplain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    target: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let target = string(&mut env, &target);
    let json = route_explain_json(std::path::Path::new(&dir), &target);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeRouteAudit(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = route_audit_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}


fn dns_explain_json(data_dir: &std::path::Path, domain: &str) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::DnsExplain { domain: domain.trim().to_string() }) {
        Ok(nexus_wire::CtlResponse::DnsExplained(d)) => serde_json::json!({ "ok": true, "summary": format!("{d:?}") }).to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// DNS 解析探测（R155）：经控制套接字让核心按网卡上同样的方式回答一遍，再合成结论。只读：不改规则与配置。
pub fn dns_probe_json(data_dir: &std::path::Path, name: &str, facts: &str) -> String {
    let facts: dns_probe::Facts = match serde_json::from_str(facts) {
        Ok(facts) => facts,
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("外壳事实不合法：{e}") }).to_string(),
    };
    let host = dns_probe::host_of(name);
    let request = nexus_wire::CtlRequest::DnsProbe { name: host.clone(), full_capture: facts.full_capture };
    let value = match ctl_request_timeout(data_dir, request, std::time::Duration::from_secs(12)) {
        Ok(nexus_wire::CtlResponse::DnsProbed(report)) => {
            let mut value = dns_probe::explain(Ok(&report), &facts);
            value["name"] = serde_json::Value::String(report.name.clone());
            if host != name.trim() {
                // 贴进来的是完整地址：说明只探测了其中的主机名。
                value["input_note"] = serde_json::Value::String(format!("已按主机名 {} 探测（端口与路径不影响解析）", report.name));
            }
            value
        }
        Ok(nexus_wire::CtlResponse::Error(e)) if e.code == nexus_wire::ErrorCode::InvalidInput => {
            serde_json::json!({ "ok": false, "error": e.message })
        }
        Ok(nexus_wire::CtlResponse::Error(e)) => dns_probe::explain(Err(dns_probe::Failure::Unreachable(e.message)), &facts),
        Ok(_) => dns_probe::explain(Err(dns_probe::Failure::Unreachable("核心版本不支持 DNS 探测".into())), &facts),
        Err(e) => dns_probe::explain(Err(dns_probe::Failure::Unreachable(e)), &facts),
    };
    value.to_string()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDnsProbe(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    name: JString,
    facts: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let name = string(&mut env, &name);
    let facts = string(&mut env, &facts);
    let json = dns_probe_json(std::path::Path::new(&dir), &name, &facts);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn flow_recent_json(data_dir: &std::path::Path, limit: u32) -> String {
    match ctl_request_sync(data_dir, nexus_wire::CtlRequest::FlowRecent { limit }) {
        Ok(nexus_wire::CtlResponse::Flows(events)) => serde_json::json!({ "ok": true, "events": events }).to_string(),
        Ok(nexus_wire::CtlResponse::Error(e)) => serde_json::json!({ "ok": false, "error": e.message }).to_string(),
        Ok(other) => serde_json::json!({ "ok": false, "error": format!("未预期的回应：{other:?}") }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDnsExplain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    domain: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let domain = string(&mut env, &domain);
    let json = dns_explain_json(std::path::Path::new(&dir), &domain);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeFlowRecent(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    limit: jint,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = flow_recent_json(std::path::Path::new(&dir), limit.max(1) as u32);
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

pub fn proxy_engine_summary_json(data_dir: &std::path::Path) -> String {
    let view = nexus_cli::proxy_engine::status(data_dir);
    serde_json::to_string(&view).unwrap_or_else(|_| "{}".into())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSetNativeLibDir(
    mut env: JNIEnv,
    _class: JClass,
    native_lib_dir: JString,
) {
    let dir = string(&mut env, &native_lib_dir);
    if !dir.trim().is_empty() {
        nexus_cli::proxy_engine::set_native_lib_dir(PathBuf::from(dir.trim()));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeProxyEngineEnabled(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jboolean {
    let dir = string(&mut env, &data_dir);
    nexus_cli::proxy_engine::engine_enabled(std::path::Path::new(&dir)) as jboolean
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeProxyEngineSummary(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let json = proxy_engine_summary_json(std::path::Path::new(&dir));
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    // covers: R79, R142, R143, R147
    use super::*;

    // covers: R196
    // 首页测速：结果 JSON 带 Mbit/s 与中文路径；核心没起来时如实报错，不编造数字。
    #[test]
    fn speed_test_json_reports_rates_or_error() {
        let r = nexus_wire::SpeedTestReport {
            device: "laptop".into(),
            path: Some(nexus_core_proto::PathKind::Relay),
            rtt_ms: Some(120),
            down_bytes: 1_000_000,
            down_ms: 1_000,
            up_bytes: 0,
            up_ms: 0,
        };
        let j = speed_report_json(&r);
        assert_eq!(j["ok"], true);
        assert_eq!(j["path_label"], "中继");
        assert!((j["down_mbps"].as_f64().unwrap() - 8.0).abs() < 1e-9);
        assert!(j["up_mbps"].is_null());
        let dir = std::env::temp_dir().join(format!("nexus-android-speed-{}", std::process::id()));
        let out: serde_json::Value = serde_json::from_str(&speed_test_json(&dir, "", 1)).unwrap();
        assert_eq!(out["ok"], false, "{out}");
        assert!(out["down_mbps"].is_null(), "{out}");
    }

    // FP-R155-03：核心没起来时的 DNS 探测
    #[test]
    fn dns_probe_without_a_core() {
        // covers: R155
        let dir = std::env::temp_dir().join(format!("nexus-dns-probe-{}", std::process::id()));
        let v: serde_json::Value = serde_json::from_str(&dns_probe_json(&dir, "web.home.internal", r#"{"vpn_running":false}"#)).unwrap();
        assert_eq!(v["verdict"], "vpn_off");
        let v: serde_json::Value =
            serde_json::from_str(&dns_probe_json(&dir, "web.home.internal", r#"{"vpn_running":true,"private_dns_mode":"hostname"}"#)).unwrap();
        assert_eq!(v["verdict"], "core_unreachable");
        assert!(v["private_dns"]["warning"].is_string());
        let v: serde_json::Value = serde_json::from_str(&dns_probe_json(&dir, "x", "not json")).unwrap();
        assert_eq!(v["ok"], false);
        assert!(!dir.exists(), "探测不写数据目录");
    }

    // FP-R147-02：核心没起来时的只读状态查询
    #[test]
    fn vpn_status_without_a_core() {
        let dir = std::env::temp_dir().join(format!("nexus-android-vpn-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // 网卡已建立、运行时没在跑：断开重连中，按退避重启。
        let facts = r#"{"user_enabled":true,"service_active":true,"has_network":true,"power_mode":"balanced"}"#;
        let v: serde_json::Value = serde_json::from_str(&vpn_status_json(&dir, facts)).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["state"], "reconnecting", "{v}");
        assert_eq!(v["runtime"], "idle", "{v}");
        assert_eq!(v["action"]["kind"], "restart", "{v}");
        assert!(!v["text"].as_str().unwrap().contains("已连接"), "{v}");
        // 网卡没建立：已停止，不去问核心。
        let v: serde_json::Value = serde_json::from_str(&vpn_status_json(&dir, "{}")).unwrap();
        assert_eq!(v["state"], "stopped", "{v}");
        assert_eq!(v["action"]["kind"], "none", "{v}");
        // 外壳的事实不合法：如实报错，不崩溃。
        let v: serde_json::Value = serde_json::from_str(&vpn_status_json(&dir, "{")).unwrap();
        assert_eq!(v["ok"], false, "{v}");
        assert!(v["error"].as_str().is_some(), "{v}");
        // 只读：不创建数据目录。
        assert!(!dir.exists());
    }

    // covers: R153
    #[test]
    fn policy_notice_without_a_core_reports_an_error() {
        let dir = std::env::temp_dir().join(format!("nexus-android-policy-notice-{}", std::process::id()));
        let v: serde_json::Value = serde_json::from_str(&policy_notice_json(&dir, "", true)).unwrap();
        assert_eq!(v["ok"], false, "{v}");
        assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
        assert!(!dir.exists());
    }

    #[test]
    fn proxy_engine_summary_reports_safe_defaults_without_secrets() {
        let dir = std::env::temp_dir().join(format!("nexus-android-pe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let raw = proxy_engine_summary_json(&dir);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["state"], "stopped");
        assert!(v.get("secret").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rendezvous_extra() {
        assert_eq!(rendezvous_override(""), None);
        assert_eq!(rendezvous_override("default"), None);
        assert_eq!(rendezvous_override("disabled"), Some(None));
        assert_eq!(rendezvous_override("http://10.0.0.1:8080/pkarr"), Some(Some("http://10.0.0.1:8080/pkarr".into())));
    }

    // FP-12.3-01：通知内容和按钮对应的裁决
    #[test]
    fn approval_notices_and_decisions() {
        // covers: R96
        use nexus_core_proto::approval::Decision;
        let a = nexus_wire::ApprovalInfo {
            id: "a1b2".into(),
            node: "home".into(),
            agent_label: "ci".into(),
            agent_id: nexus_core_proto::PublicKey([3; 32]),
            via: "laptop".into(),
            capability: "term.exec".into(),
            resource: "home".into(),
            detail: "echo ok".into(),
            reason: Some("部署".into()),
            created_at: nexus_core_proto::Timestamp(1_000),
            deadline: nexus_core_proto::Timestamp(46_000),
        };
        let n = approval_notice(&a);
        assert_eq!(n["key"], "home/a1b2");
        assert_eq!(n["title"], "ci 想在 home 上 term.exec");
        assert_eq!(n["text"], "echo ok\n理由：部署\n经 laptop；没人裁决时到期自动拒绝");
        assert_eq!(n["deadline_ms"], 46_000);
        let n = approval_notice(&nexus_wire::ApprovalInfo { reason: None, detail: String::new(), ..a.clone() });
        // covers: R139
        let q = nexus_wire::QuestionInfo {
            id: "0a0b0c0d".into(),
            node: a.node.clone(),
            agent_label: "ci".into(),
            agent_id: a.agent_id,
            spec: nexus_core_proto::question::QuestionSpec {
                kind: nexus_core_proto::question::QuestionKind::Single,
                prompt: "部署到哪里？".into(),
                options: vec!["staging".into(), "prod".into()],
            },
            reason: None,
            created_at: a.created_at,
            deadline: a.deadline,
        };
        let qn = question_notice(&q);
        assert_eq!(qn["question"], true);
        assert_eq!(qn["key"], format!("{}/q/0a0b0c0d", a.node));
        assert!(qn["text"].as_str().unwrap().starts_with("部署到哪里？\n单选题"), "{qn}");
        assert!(n["text"].as_str().unwrap().starts_with("home\n未说明原因"), "{n}");
        // covers: R137
        let signed = signed_approval_notice(&nexus_wire::ApprovalInfoV2 {
            info: a.clone(),
            signature: Some(nexus_core_proto::approval::SignRequirement { max_ttl_ms: 600_000 }),
        });
        assert_eq!((signed["signed"].as_bool(), signed["max_ttl_ms"].as_u64()), (Some(true), Some(600_000)), "{signed}");
        assert!(signed["title"].as_str().unwrap().starts_with("需本人签名"), "{signed}");
        let plain = signed_approval_notice(&nexus_wire::ApprovalInfoV2 { info: a.clone(), signature: None });
        assert_eq!(plain.get("signed"), None, "{plain}");

        assert_eq!(approval_decision("once", 0, "").unwrap(), Decision::Once);
        assert_eq!(approval_decision("ttl", 600_000, "").unwrap(), Decision::Ttl { ttl_ms: 600_000 });
        assert_eq!(approval_decision("deny", 0, " 先跑单测 ").unwrap(), Decision::Deny { note: "先跑单测".into() });
        assert!(approval_decision("maybe", 0, "").is_err());
        // 核心没起来时如实报错，不崩溃。
        let dir = std::env::temp_dir().join(format!("nexus-android-approval-{}", std::process::id()));
        let v: serde_json::Value = serde_json::from_str(&approval_list_json(&dir)).unwrap();
        assert_eq!(v["ok"], false, "{v}");
        let v: serde_json::Value = serde_json::from_str(&approval_decide_json(&dir, "home", "x", "maybe", 0, "")).unwrap();
        assert_eq!(v["error"], "不认识的裁决 maybe", "{v}");
    }

    // FP-11.2-06：核心还没起来（没有控制套接字）时界面显示正在启动；交回的内容不对也不影响
    #[test]
    fn screen_before_the_core_is_up() {
        let dir = std::env::temp_dir().join(format!("nexus-android-test-{}", std::process::id()));
        for held in ["", "{", r#"{"state":"starting","message":"x"}"#] {
            let v: serde_json::Value = serde_json::from_str(&screen_json(&dir, held, false, 0)).unwrap();
            assert_eq!(v["state"], "starting", "{v}");
        }
    }
}

#[cfg(test)]
mod diag_tests {
    // covers: R174
    #[test]
    fn diag_summary_reads_core_events_and_summarizes_recent_drops() {
        let dir = std::env::temp_dir().join(format!("nexus-android-diag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lines = [
            r#"{"t":1000,"kind":"conn.open","peer":"abcd1234","path":"direct"}"#,
            r#"{"t":2500,"kind":"conn.close","peer":"abcd1234","reason":"空闲超时","lived_ms":1500,"by":"network"}"#,
            r#"{"t":2600,"kind":"panic","message":"boom"}"#,
        ];
        std::fs::write(dir.join(nexus_fabric::diag::FILE_NAME), lines.join("\n")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&super::diag_summary_json(&dir, 10_000, 2)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["drops"][0]["peer"], "abcd1234");
        assert_eq!(v["drops"][0]["shortest_ms"], 1500);
        assert_eq!(v["panics"], 1);
        assert_eq!(v["recent"].as_array().unwrap().len(), 2);
        assert_eq!(v["recent"][0]["kind"], "panic", "最新的在前");
        assert!(v["recent"][1]["text"].as_str().unwrap().contains("conn.close"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Open the selected app-private profile before presenting the owner prompt.
/// The Java SDK lacks O_DIRECTORY; the native kernel call retains atomic
/// directory, no-follow and close-on-exec checks even on API 26.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeOpenDriveSourceProfile(
    mut env: JNIEnv, _class: JClass, selected: JString,
) -> jint {
    let path = string(&mut env, &selected);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        open_source_profile(std::path::Path::new(&path))
            .map(IntoRawFd::into_raw_fd).unwrap_or(-1)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
        -1
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_source_profile(path: &std::path::Path) -> std::io::Result<OwnedFd> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    if !path.is_absolute() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "absolute profile required"));
    }
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid profile"))?;
    // The path comes from the same-UID trusted Activity's own profile selection,
    // not task data. Android system ancestors may legitimately be aliases.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY
        | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if raw < 0 { return Err(std::io::Error::last_os_error()); }
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "invalid private profile"));
    }
    // Only explicit registration may tighten mode; nativeDriveSource checks
    // exact mode 0700 again before any socket access or authority mutation.
    Ok(file.into())
}

/// Local UI only: no arbitrary profile path, credential or remote authority input.
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDriveSource(
    mut env: JNIEnv, _class: JClass, fd: jint, action: JString, id: JString,
    path: JString, commit: JString, https: JString, cert: JString, approve: jboolean,
) -> jstring {
    let args = [action, id, path, commit, https, cert].map(|s| string(&mut env, &s));
    let result = drive_source_json(fd, args, approve != 0);
    env.new_string(result).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn drive_source_json(fd: i32, [action, id, path, commit, https, cert]: [String; 6], approve: bool) -> String {
    use nexus_cli::source_authority::SourceCmd;
    let denied = || serde_json::json!({"ok": false, "error":"来源授权未确认"}).to_string();
    // JNI integers are not proof of a live descriptor. Kernel duplication
    // validates the integer before constructing an owned Rust descriptor.
    let Ok(pinned) = duplicate_source_profile(fd) else { return denied(); };
    // Read-only exact preparation: unlike Inspect, this revalidates live
    // enrolled owner and the immutable file manifest/size through the pinned FD.
    // No URL/certificate or approval input can be supplied to this action.
    if action == "prepare" {
        if approve || !https.is_empty() || !cert.is_empty() { return denied(); }
        let Ok(identity) = nexus_cli::drive::PrivateSourceIdentity::new(&id, 1) else { return denied(); };
        let Ok(rt) = mobile_power::shared_runtime() else { return denied(); };
        let resolved = rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                let authority = nexus_cli::source_authority::PinnedSourceAuthority::open(std::fs::File::from(pinned)).await?;
                authority.resolve(&identity, &path, &commit).await
            }).await
        });
        let Ok(Ok(record)) = resolved else { return denied(); };
        // Only confirmation metadata. Transport must independently resolve the
        // pinned descriptor again and match the exact size budget before IO.
        return serde_json::json!({"ok": true, "source": {
            "id": record.id, "revision": record.revision, "path": record.path,
            "commit": record.commit, "manifest": record.manifest, "size": record.size,
            "tls_dns_name": record.tls_dns_name, "cert_sha256": record.cert_sha256
        }}).to_string();
    }
    let cmd = match action.as_str() {
        "register" if approve => SourceCmd::Register { id, path, at: commit, https, cert_sha256: cert, approve },
        "inspect" => SourceCmd::Inspect { id },
        "revoke" if approve => SourceCmd::Revoke { id, revision: 1, approve },
        _ => return denied(),
    };
    let Ok(rt) = mobile_power::shared_runtime() else { return denied(); };
    let mut output = nexus_cli::Captured::default();
    let code = rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(30),
            nexus_cli::source_authority::run_owner_pinned(std::fs::File::from(pinned), &cmd, &mut output)).await
    });
    if !matches!(code, Ok(0)) { return denied(); }
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else { return denied(); };
    serde_json::json!({"ok": true, "source":record["source"]}).to_string()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn duplicate_source_profile(fd: i32) -> std::io::Result<OwnedFd> {
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 { return Err(std::io::Error::last_os_error()); }
    // Only the successful kernel-returned duplicate becomes owned.
    let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let file = std::fs::File::from(owned);
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() }
        || m.permissions().mode() & 0o7777 != 0o700 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "invalid private profile"));
    }
    // The owned file was validated; return it without reopening a path.
    Ok(file.into())
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod source_fd_tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn prepare_source_rejects_invalid_profile_fd() {
        let args = ["prepare", "fixture", "demo:/file", &"a".repeat(64), "", ""].map(str::to_owned);
        let value: serde_json::Value = serde_json::from_str(&drive_source_json(-1, args, false)).unwrap();
        assert_eq!(value["ok"], false);
        assert!(value.get("source").is_none());
    }

    #[test]
    fn source_profile_open_rejects_non_directory_and_final_symlink() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let path = std::env::temp_dir().join(format!("nexus-android-source-open-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let alias = path.join("alias");
        symlink(&path, &alias).unwrap();
        let file = path.join("plain");
        std::fs::write(&file, b"not a directory").unwrap();
        let pinned = open_source_profile(&path).unwrap();
        let flags = unsafe { libc::fcntl(pinned.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        assert!(duplicate_source_profile(pinned.as_raw_fd()).is_ok());
        assert!(open_source_profile(&alias).is_err());
        assert!(open_source_profile(&file).is_err());
        assert!(open_source_profile(std::path::Path::new("relative")).is_err());
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn untrusted_jni_integer_never_becomes_an_owned_invalid_fd() {
        assert!(duplicate_source_profile(-1).is_err());
        assert!(duplicate_source_profile(i32::MAX).is_err());
        let null = std::fs::File::open("/dev/null").unwrap();
        assert!(duplicate_source_profile(null.as_raw_fd()).is_err());
        // Use a high descriptor to avoid races with ordinary low-FD opens in
        // other tests. The kernel returned it, then we close it exactly once.
        let closed = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 128) };
        assert!(closed >= 0);
        assert_eq!(unsafe { libc::close(closed) }, 0);
        assert!(duplicate_source_profile(closed).is_err());
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn drive_source_json(_fd: i32, _args: [String; 6], _approve: bool) -> String {
    serde_json::json!({"ok": false, "error":"该平台不支持来源授权"}).to_string()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDriveDownload(
    mut env: JNIEnv, _class: JClass, data_dir: JString, job: JString, path: JString, commit: JString,
) -> jstring {
    let dir = string(&mut env, &data_dir);
    let job = string(&mut env, &job);
    let path = string(&mut env, &path);
    let commit = string(&mut env, &commit);
    let result = drive_download_json(std::path::Path::new(&dir), &job, &path, &commit);
    env.new_string(result).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Local trusted registered-source adapter; not exposed by WorkspaceDownloadJob.
/// The caller must have explicitly authorized its task scope; no remote inputs.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDriveDownloadRegistered(
    mut env: JNIEnv, _class: JClass, transfer: JObject, fd: jint,
    job: JString, path: JString, commit: JString, source: JString, revision: jlong, timeout_ms: jlong,
) -> jstring {
    let args = [job, path, commit, source].map(|value| string(&mut env, &value));
    let [job, path, commit, source] = args;
    let result = registered_source::run(&mut env, transfer, fd, job, path, commit, source,
        revision.try_into().unwrap_or(0), timeout_ms.try_into().unwrap_or(0));
    env.new_string(result.to_string()).map(|value| value.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Synchronous native bridge. Java must use a worker thread.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn drive_download_json(data_dir: &std::path::Path, job: &str, path: &str, commit: &str) -> String {
    let ctl = nexus_cli::UnixCtl::new(data_dir, None);
    match mobile_power::shared_runtime() {
        Ok(rt) => rt.block_on(async {
            match tokio::time::timeout(std::time::Duration::from_secs(300),
                nexus_cli::drive::download_private(&ctl, data_dir, job, path, commit)).await {
                Ok(result) => result.to_string(),
                Err(_) => serde_json::json!({"ok": false, "error": "下载任务超时"}).to_string(),
            }
        }),
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn drive_download_json(_data_dir: &std::path::Path, _job: &str, _path: &str, _commit: &str) -> String {
    serde_json::json!({"ok": false, "error": "该平台不支持 Android 私有下载"}).to_string()
}

#[cfg(test)]
mod connection_settings_tests {
    use super::*;

    // covers: R298 F298-3
    #[test]
    fn connection_settings_start_plan_and_overrides() {
        use nexus_core_proto::connection_settings::ConnectionSettings;
        let defaults = ConnectionSettings::default().to_json();
        let (cfg, extra) = start_transport(None, None, Some(&defaults), true).unwrap();
        let nexus_fabric_iroh::Relay::Pool(pool) = cfg.relay else { panic!("R291 默认中继含公共后备，应为池") };
        assert_eq!(pool[0], "https://signal.bewith.link");
        assert!(pool.len() > 1);
        assert_eq!(cfg.rendezvous.as_deref(), Some("https://signal.bewith.link/pkarr"));
        assert_eq!(extra, vec!["http://124.221.50.187:3341/pkarr".to_string()]);
        // relay override 只影响中继侧，碰头仍来自连接配置
        let (cfg, extra) = start_transport(Some("default"), None, Some(&defaults), true).unwrap();
        assert_eq!(cfg.relay, nexus_fabric_iroh::Relay::Default);
        assert_eq!(cfg.rendezvous.as_deref(), Some("https://signal.bewith.link/pkarr"));
        assert_eq!(extra.len(), 1);
        // rendezvous override 只影响碰头侧：disabled 为空，不偷偷切回默认
        let (cfg, extra) = start_transport(None, Some("disabled"), Some(&defaults), true).unwrap();
        let nexus_fabric_iroh::Relay::Pool(pool) = cfg.relay else { panic!("默认中继池") };
        assert_eq!(pool[0], "https://signal.bewith.link");
        assert_eq!(cfg.rendezvous, None);
        assert!(extra.is_empty());
        // 已保存显式 relay false 不被新默认 true 覆盖：只走预置中继。
        let explicit_off = defaults.replace("\"relay_public_fallback\":true", "\"relay_public_fallback\":false");
        let (cfg, _) = start_transport(None, None, Some(&explicit_off), true).unwrap();
        assert_eq!(cfg.relay, nexus_fabric_iroh::Relay::Custom("https://signal.bewith.link".into()));
        let (cfg, extra) = start_transport(Some("disabled"), Some("default"), Some(&defaults), true).unwrap();
        assert_eq!(cfg.relay, nexus_fabric_iroh::Relay::Disabled);
        assert_eq!(cfg.rendezvous.as_deref(), Some(nexus_fabric_iroh::rendezvous::DEFAULT_URL));
        assert!(extra.is_empty());
        // 空候选 + fallback 关闭 → disabled
        let cleared = ConnectionSettings { relay_candidates: vec![], relay_public_fallback: false, rendezvous_candidates: vec![], rendezvous_public_fallback: false, ..ConnectionSettings::default() };
        let (cfg, extra) = start_transport(None, None, Some(&cleared.to_json()), true).unwrap();
        assert_eq!(cfg.relay, nexus_fabric_iroh::Relay::Disabled);
        assert_eq!(cfg.rendezvous, None);
        assert!(extra.is_empty());
        // Java 在损坏配置时传 publicFallbackOnly；普通公共后备语义
        let (cfg, extra) = start_transport(None, None, Some(&ConnectionSettings::public_fallback_only().to_json()), true).unwrap();
        assert_eq!(cfg.relay, nexus_fabric_iroh::Relay::Default);
        assert_eq!(cfg.rendezvous.as_deref(), Some(nexus_fabric_iroh::rendezvous::DEFAULT_URL));
        assert!(extra.is_empty());
        // 非法/损坏 JSON 与覆盖地址直接拒绝，不静默回退
        assert!(start_transport(None, None, Some("{"), true).is_err());
        assert!(start_transport(None, None, Some(&defaults.replace("\"seeded\":true", "\"seeded\":false")), true).is_err());
        assert!(start_transport(None, None, Some(&defaults.replace("\"version\":1", "\"version\":2")), true).is_err());
        assert!(start_transport(None, None, Some(&defaults.replace("https://signal.bewith.link", "https://u:p@signal.bewith.link")), true).is_err());
        assert!(start_transport(None, None, Some(&defaults.replace("https://signal.bewith.link/pkarr", "https://signal.bewith.link/other")), true).is_err());
        let dup = ConnectionSettings::default().to_json().replace("[\"https://signal.bewith.link\"]", "[\"https://signal.bewith.link\",\"https://signal.bewith.link\"]");
        assert!(start_transport(None, None, Some(&dup), true).is_err());
        assert!(start_transport(Some("http://u:p@relay.example"), None, Some(&defaults), true).is_err());
        assert!(start_transport(None, Some("http://relay.example/notpkarr"), None, true).is_err());
        // 多候选按序；fallback 追加到末尾
        let multi = ConnectionSettings { relay_candidates: vec!["https://a.example".into(), "https://b.example".into()], relay_public_fallback: true, rendezvous_candidates: vec!["https://pk.example/pkarr".into()], rendezvous_public_fallback: false, ..ConnectionSettings::default() };
        let (cfg, _) = start_transport(None, None, Some(&multi.to_json()), true).unwrap();
        let nexus_fabric_iroh::Relay::Pool(pool) = cfg.relay else { panic!("expected pool") };
        assert_eq!(pool[0], "https://a.example");
        assert_eq!(pool[1], "https://b.example");
        assert!(pool.len() > 2);
        assert_eq!(cfg.rendezvous.as_deref(), Some("https://pk.example/pkarr"));
    }
}
