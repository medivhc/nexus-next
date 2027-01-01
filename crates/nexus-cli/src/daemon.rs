//! 常驻程序：命令行的 `nexus daemon` 和 Android 应用都从这里启动。

use crate::tun;
use nexus_fabric::{read_msg, write_msg, FrameReader};
use nexus_fabric_iroh::{Config, IrohTransport, Relay};
use nexus_net_core::fakeip::FakePool;
use nexus_runtime::node_management::ManagedPlatform;
use nexus_runtime::{ctl_session, load_or_create_device_key, CtlCall, Node};
use nexus_sys_real::RealSystem;
use nexus_wire::{CtlHello, CtlRequest, CtlResponse, ErrorCode, Input, WireError};
use std::time::Duration;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::ctl_endpoint::{self, BoxedCtlStream, CtlKind};
#[cfg(target_os = "linux")]
pub use crate::linux_management::ServiceBinding as ManagedServiceBinding;

/// 命令行参数对应的传输设置。`relay` 可以给多个：多于一个时是中继候选池（R127），iroh 选 home relay，
/// Nexus 在它故障时切换。`default`（公共中继）可以和自建地址混写：展开为公共中继地址并入池子，
/// 公共中继只作后备、自建优先（R182）。`disabled` 只能单独用，混写报错——
/// 它和别的候选同时出现时意图不明，静默丢弃任何一边都会误导。
pub fn transport_config(local_only: bool, relay: &[String], no_discovery: bool) -> Result<Config, String> {
    transport_config_with_public_fallback(local_only, relay, no_discovery, true, None)
}

/// R291：带公共中继后备开关与（测试注入的）公共 URL 集合的传输配置构造。
pub fn transport_config_with_public_fallback(
    local_only: bool,
    relay: &[String],
    no_discovery: bool,
    public_fallback: bool,
    public_urls: Option<&[String]>,
) -> Result<Config, String> {
    if local_only {
        return Ok(Config::local_only());
    }
    let defaults = public_urls.map(|v| v.to_vec()).unwrap_or_else(nexus_fabric_iroh::public_relay_urls);
    let relay = parse_relay_with(relay, public_fallback, &defaults)?;
    let rendezvous = (!no_discovery).then(|| nexus_fabric_iroh::rendezvous::DEFAULT_URL.to_string());
    Ok(Config {
        relay,
        discovery: !no_discovery,
        bind: None,
        direct: true,
        scheduling: true,
        rendezvous,
        allow_virtual_direct: false,
        keepalive: None,
        public_relay_fallback: public_fallback,
        public_relay_urls: public_urls.map(|v| v.to_vec()),
        allow_loopback_relays: false,
        egress_proxy: nexus_fabric_iroh::EgressProxy::Direct,
    })
}

/// R291：解析 CLI > 环境的公共后备开关；未给时为默认 on。非法值在启动前报错。
pub fn resolve_public_relay_fallback(cli: Option<&str>, env_value: Option<&str>) -> Result<bool, String> {
    fn parse_one(value: &str, source: &str) -> Result<bool, String> {
        match value.trim() {
            "on" => Ok(true),
            "off" => Ok(false),
            other => Err(format!("{source} 只接受 on 或 off：{other}")),
        }
    }
    match (cli, env_value) {
        (Some(v), _) => parse_one(v, "--public-relay-fallback"),
        (None, Some(v)) => parse_one(v, "NEXUS_PUBLIC_RELAY_FALLBACK"),
        (None, None) => Ok(true),
    }
}

fn default_relay_fallback_true() -> bool {
    true
}

#[derive(serde::Deserialize)]
struct ConnectionJson {
    #[serde(default)]
    relay_candidates: Vec<String>,
    #[serde(default = "default_relay_fallback_true")]
    relay_public_fallback: bool,
    #[serde(default, rename = "relayOverride")]
    relay_override: Option<String>,
}

/// R291/R285 核心契约：解析 Android/嵌入端连接配置 JSON，显式接受 `relay_public_fallback`
/// （缺省 true）并落到配置；`relayOverride` 的 `default`/`disabled`/URL 仅本次精确覆盖，
/// URL 为显式单一选择不自动追加公共。
pub fn connection_json_transport_config(
    json: &str,
    local_only: bool,
    no_discovery: bool,
) -> Result<Config, String> {
    if local_only {
        return Ok(Config::local_only());
    }
    let parsed: ConnectionJson = serde_json::from_str(json).map_err(|e| format!("连接配置 JSON 无效：{e}"))?;
    let fallback = parsed.relay_public_fallback;
    let override_value = parsed.relay_override.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (args, parse_fallback) = match override_value {
        Some("default") => (vec!["default".to_string()], fallback),
        Some("disabled") => (vec!["disabled".to_string()], false),
        Some(url) => (vec![url.to_string()], false),
        None if parsed.relay_candidates.is_empty() => {
            if fallback {
                (vec!["default".to_string()], true)
            } else {
                (vec!["disabled".to_string()], false)
            }
        }
        None => (parsed.relay_candidates, fallback),
    };
    let mut cfg = transport_config_with_public_fallback(local_only, &args, no_discovery, parse_fallback, None)?;
    cfg.public_relay_fallback = match override_value {
        Some("default") => fallback,
        Some(_) => false,
        None => fallback,
    };
    Ok(cfg)
}

pub(crate) fn parse_relay_with(relay: &[String], public_fallback: bool, public_urls: &[String]) -> Result<Relay, String> {
    // 先去重：重复写同一个候选（包括 disabled）是脚本叠加参数的常见形态，容忍。
    let mut values: Vec<&str> = Vec::new();
    for u in relay {
        if !values.contains(&u.as_str()) {
            values.push(u.as_str());
        }
    }
    if values.contains(&"disabled") {
        return if values.len() == 1 {
            Ok(Relay::Disabled)
        } else {
            Err("--relay disabled 不能和别的候选混写：要么不用中继，要么给出候选".to_string())
        };
    }
    let key = |u: &str| {
        nexus_fabric_iroh::canonical_public_relay(u).unwrap_or_else(|| u.trim_end_matches('/').to_string())
    };
    let defaults: Vec<String> = public_urls.iter().map(|u| key(u)).collect();
    let is_public_url = |u: &str| {
        nexus_fabric_iroh::canonical_public_relay(u).is_some() || defaults.iter().any(|d| *d == key(u))
    };
    if values.is_empty() {
        return Ok(if public_fallback { Relay::Default } else { Relay::Disabled });
    }
    let only_default = values.iter().all(|u| *u == "default");
    if only_default {
        return Ok(Relay::Default);
    }
    let mut pool: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let push = |u: String, pool: &mut Vec<String>, seen: &mut Vec<String>| {
        let k = key(&u);
        if !seen.contains(&k) {
            seen.push(k);
            pool.push(u);
        }
    };
    for u in &values {
        if *u == "default" {
            for public in &defaults {
                push(public.clone(), &mut pool, &mut seen);
            }
        } else if is_public_url(u) {
            let canonical = nexus_fabric_iroh::canonical_public_relay(u).unwrap_or_else(|| key(u));
            push(canonical, &mut pool, &mut seen);
        } else {
            push((*u).to_string(), &mut pool, &mut seen);
        }
    }
    if public_fallback {
        for public in &defaults {
            push(public.clone(), &mut pool, &mut seen);
        }
    }
    let pool_has_public = pool.iter().any(|u| {
        nexus_fabric_iroh::canonical_public_relay(u).is_some() || defaults.iter().any(|d| *d == key(u))
    });
    if pool.len() == 1 && !pool_has_public {
        Ok(Relay::Custom(pool.pop().unwrap()))
    } else {
        Ok(Relay::Pool(pool))
    }
}

/// `--rendezvous` 可以给多个（R130）：第一个是主碰头服务，其余是额外的；
/// `default` 展开为公共碰头服务，可以和自建混写，短码发布到全部、查询任意一个。
/// 没给时返回 `None`（调用方保留按发现开关定的默认值）。`disabled` 只能单独用，混写报错。
/// 解析结果：外层 `None` 表示没给；内层是（主碰头服务，其余候选），主为 `None` 表示禁用。
pub type RendezvousCandidates = Option<(Option<String>, Vec<String>)>;

pub fn parse_rendezvous(values: &[String]) -> Result<RendezvousCandidates, String> {
    if values.is_empty() {
        return Ok(None);
    }
    let mut deduped: Vec<&str> = Vec::new();
    for v in values {
        if !deduped.contains(&v.as_str()) {
            deduped.push(v.as_str());
        }
    }
    if deduped.contains(&"disabled") {
        return if deduped.len() == 1 {
            Ok(Some((None, Vec::new())))
        } else {
            Err("--rendezvous disabled 不能和别的候选混写：要么不用碰头服务，要么给出候选".to_string())
        };
    }
    let mut urls: Vec<String> = Vec::new();
    for v in &deduped {
        let url = if *v == "default" {
            nexus_fabric_iroh::rendezvous::DEFAULT_URL.to_string()
        } else {
            v.to_string()
        };
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    let mut iter = urls.into_iter();
    Ok(Some((iter.next(), iter.collect())))
}

/// `--tun-net`：网段的起点加前缀。
pub fn parse_tun_net(s: &str) -> Option<nexus_net_core::fakeip::FakePool> {
    let (ip, prefix) = s.split_once('/')?;
    nexus_net_core::fakeip::FakePool::new(ip.parse().ok()?, prefix.parse().ok()?)
}

/// 完整节点的虚拟网卡。
pub enum Tun {
    /// 常驻程序自己建网卡（Linux、macOS、Windows）。
    Named { name: String, pool: FakePool },
    /// 别人建好的网卡（Android 的 VpnService），`label` 只用于显示。
    Device {
        device: tun_rs::AsyncDevice,
        label: String,
        pool: FakePool,
        app_router: Option<tun::AppRouter>,
        on_traffic: Option<tun::TrafficObserver>,
    },
}

pub struct Options {
    pub data_dir: PathBuf,
    pub agent_socket: PathBuf,
    pub name: Option<String>,
    pub config: Config,
    /// 已经在监听的统一入口。
    pub proxy: Option<tokio::net::TcpListener>,
    pub tun: Option<Tun>,
    #[cfg(target_os = "linux")]
    pub managed_services: Vec<ManagedServiceBinding>,
    /// 出口可以连本机网卡上的地址（只用于测试）。
    pub exit_to_own_addresses: bool,
    /// 连通性韧性（R127–R135）：额外的碰头服务、成员中继、LAN Gateway。
    pub mesh: MeshOptions,
    /// 同机归属与能力标签（R148）。
    pub host: HostOptions,
    /// 移动端电源模式（R281）：`Some` 时按 `PowerPolicy` 注入传输层路径心跳/空闲超时；
    /// `None` 是桌面/服务器默认（保持 1s/5s）。
    pub power_mode: Option<nexus_net_core::power::PowerMode>,
}

/// `daemon` 的同机归属与能力标签参数（R148）。
#[derive(Clone, Debug, Default)]
pub struct HostOptions {
    /// `--host-group`：手工同机标签（启动时设置并保存）。
    pub host_group: Option<String>,
    /// 本机作为锚点运行时的锚点地址。
    pub anchor_url: Option<String>,
    /// 启动参数摘要（R154）：命令行启动时由 `launch::params` 求得；嵌入式运行时（Android）为空。
    pub launch: Option<Vec<nexus_wire::management::LaunchParam>>,
}

/// 系统的 IPv4 路由（接口名、目的网段、前缀长度）。Linux 读 /proc/net/route，其他平台暂不提供。
fn system_routes() -> Vec<(String, std::net::Ipv4Addr, u8)> {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = std::fs::read_to_string("/proc/net/route") else { return Vec::new() };
        text.lines()
            .skip(1)
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let dest = u32::from_str_radix(f.get(1)?, 16).ok()?;
                let mask = u32::from_str_radix(f.get(7)?, 16).ok()?;
                // 内核把网络字节序的地址当作本机整数打印：按本机字节序还原成字节就是地址。
                Some((f[0].to_string(), std::net::Ipv4Addr::from(dest.to_ne_bytes()), mask.count_ones() as u8))
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// 本机的 machine-id（R148）：只在 Linux 上读，原始值只在内存里，发给别的设备的是以网络根公钥加盐的摘要。
fn machine_id() -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                if !s.trim().is_empty() {
                    return Ok(s.trim().to_string());
                }
            }
        }
        Err("读不到 /etc/machine-id（容器里常见；可用 nexus host-group <标签> 手工设置）".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("本平台不读取机器标识（可用 nexus host-group <标签> 手工设置）".into())
    }
}

/// 转接 UDP 数据面的默认监听地址（R188）。
pub const DEFAULT_TRANSIT_UDP: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 34342);

fn member_relay_can_retry(error: &io::Error, implicit: bool) -> bool {
    implicit && error.kind() == io::ErrorKind::AddrInUse
}

async fn spawn_member_relay(bind: std::net::SocketAddr, implicit: bool, admission: nexus_fabric_iroh::pool::Admission) -> io::Result<nexus_fabric_iroh::pool::MemberRelay> {
    use nexus_fabric_iroh::pool::MemberRelay;
    match MemberRelay::spawn(bind, admission.clone()).await {
        Ok(relay) => Ok(relay),
        Err(error) if member_relay_can_retry(&error, implicit) => {
            let relay = MemberRelay::spawn(std::net::SocketAddr::new(bind.ip(), 0), admission).await?;
            eprintln!("nexus daemon: 成员中继默认端口 {bind} 被占用，已换到空闲端口");
            Ok(relay)
        }
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => Err(io::Error::new(error.kind(), format!("成员中继端口 {bind} 被占用（{error}）；用 --relay-bind <地址:端口> 指定空闲端口，例如 0.0.0.0:3341"))),
        Err(error) => Err(error),
    }
}

/// `daemon` 的连通性韧性参数（R127–R135）。
#[derive(Clone, Debug, Default)]
pub struct MeshOptions {
    /// `--rendezvous` 给出的第二个及以后的碰头服务（第一个在 [`Config::rendezvous`]）。
    pub extra_rendezvous: Vec<String>,
    /// `--serve-relay`：在这个地址上提供只准入名册成员的中继（R129）。
    pub serve_relay: Option<std::net::SocketAddr>,
    /// 未显式指定 --relay-bind 时，端口冲突可自动回退（R271）。
    pub serve_relay_fallback: bool,
    /// `--gateway`：打开 LAN Gateway，在局域网里广播网关票据（R135）。
    pub gateway: bool,
    /// `--transit-udp`：转接 UDP 数据面的监听地址（R183）。
    pub transit_udp: Option<std::net::SocketAddr>,
    /// 没给 `--transit-udp` 时用默认端口：被占用就换随机端口（R188）。
    pub transit_udp_fallback: bool,
    /// `--transit-udp-public`：转接 UDP 对外公布的地址；空时自动。
    pub transit_udp_public: Vec<std::net::SocketAddr>,
    /// 可选双轨 Mesh v2 接入参数（R413，默认 `TransportBackend::Legacy` 不启用）。
    pub mesh_v2: crate::mesh_v2::MeshV2Options,
}

/// 把移动端电源模式（R281）翻译成传输层端点参数。
/// `None` 是桌面/服务器默认：不改 `Config`，保持现有 1s/5s 心跳与默认连接级参数。
pub fn apply_power_mode(config: &mut Config, power_mode: Option<nexus_net_core::power::PowerMode>) {
    if let Some(mode) = power_mode {
        let policy = nexus_net_core::power::PowerPolicy::for_mode(mode);
        config.keepalive = Some(nexus_fabric_iroh::PathKeepAlive {
            path_keep_alive: Duration::from_secs(policy.path_keep_alive_secs),
            path_idle_timeout: Duration::from_secs(policy.path_idle_timeout_secs),
            connection_keep_alive: Duration::from_secs(policy.connection_keep_alive_secs),
            connection_idle_timeout: Duration::from_secs(policy.connection_idle_timeout_secs),
        });
    }
}

/// 运行常驻程序，直到节点停止或 `stop` 完成。
pub async fn run(opts: Options, stop: impl std::future::Future<Output = ()>) -> io::Result<()> {
    run_inner(opts, stop, None, false, false).await
}

/// Explicit CLI startup flag only; embedded and ordinary callers remain count-only.
pub async fn run_with_job_admission_budget(opts: Options, stop: impl std::future::Future<Output = ()>, enabled: bool) -> io::Result<()> {
    run_inner(opts, stop, None, enabled, true).await
}

/// Run with an application-owned platform adapter, such as Android's VpnService.
pub async fn run_with_managed_platform(
    opts: Options,
    stop: impl std::future::Future<Output = ()>,
    platform: ManagedPlatform,
) -> io::Result<()> {
    run_inner(opts, stop, Some(platform), false, false).await
}

async fn run_inner(
    opts: Options,
    stop: impl std::future::Future<Output = ()>,
    platform: Option<ManagedPlatform>,
    job_admission_budget: bool,
    load_authority_config: bool,
) -> io::Result<()> {
    let Options {
        data_dir, agent_socket, name, mut config, proxy, tun, exit_to_own_addresses, mesh, host, power_mode,
        #[cfg(target_os = "linux")]
        managed_services,
    } = opts;
    apply_power_mode(&mut config, power_mode);
    let (data_dir, agent_socket) = (data_dir.as_path(), agent_socket.as_path());
    // 连接诊断日志（R174）：数据目录里的 diag.jsonl；桌面上同时写一行到标准错误（Android 的标准错误本来就是 daemon.log）。
    nexus_fabric::diag::init(data_dir.join(nexus_fabric::diag::FILE_NAME), !cfg!(target_os = "android"));
    nexus_fabric::diag::install_panic_hook();
    // 上次是怎么结束的（R250）：先对账再开始这次的运行记录。
    if let Some(last) = crate::last_exit::begin(data_dir) {
        if !last.reason.expected() {
            eprint!("nexus daemon: {}", last.human());
        }
        // 崩溃循环：桌面上先等 30 秒再继续，免得服务管理器每秒拉起一次把日志刷满；手机上不等（核心与界面同进程）。
        if last.crash_loop && !cfg!(target_os = "android") {
            eprintln!("nexus daemon: 最近 10 分钟异常结束 {} 次，30 秒后继续启动", last.recent_abnormal);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }
    crate::last_exit::start_heartbeat();
    let diag_config = nexus_fabric::diag::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "wire": format!("{}.{}", nexus_wire::WIRE_VERSION, nexus_wire::WIRE_MINOR),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "relay": format!("{:?}", config.relay),
        "discovery": config.discovery,
        "direct": config.direct,
        "virtual_direct": config.allow_virtual_direct,
        // 本平台是否判定虚拟网卡（R189）：Windows 暂不判定，开关在那里是空操作，日志里要看得出。
        "virtual_direct_supported": cfg!(any(target_os = "linux", target_os = "android", target_os = "macos")),
        "rendezvous": config.rendezvous.is_some(),
        "egress_proxy": config.egress_proxy.resolve().ok().flatten().map(|p| p.describe()).unwrap_or_else(|| "direct".to_string()),
        "tun": tun.is_some(),
    });
    // 终端会话交给独立的持有进程（M7.2）：常驻程序重启后会话还在。
    // 执行的命令带着本机的二进制和数据目录（M7.3b）：在这台设备上执行的 `nexus` 找得到这里的常驻程序。
    let abs_dir = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut exec_env = vec![("NEXUS_DATA_DIR".to_string(), abs_dir.display().to_string())];
    let system = match std::env::current_exe() {
        Ok(exe) => {
            exec_env.push(("NEXUS_EXE".to_string(), exe.display().to_string()));
            RealSystem::new(data_dir)?.with_session_holder(exe).with_exec_env(exec_env)
        }
        Err(_) => RealSystem::new(data_dir)?.with_exec_env(exec_env),
    };
    // 订阅拉取等传输层外的出站 HTTP 共用同一出站代理配置（R197）。
    nexus_fabric_iroh::egress_proxy::set_global(config.egress_proxy.resolve()?);
    let key = load_or_create_device_key(&system)?;
    let name = name
        .or_else(default_node_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "node".to_string());
    let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
    let name = if name.is_empty() { "node".to_string() } else { name };
    let mut transport = IrohTransport::bind(key.to_seed(), config).await?;
    for url in &mesh.extra_rendezvous {
        transport.add_fixed_rendezvous(url)?;
    }
    // 成员中继（R129）：只准入名册里的设备和管理设备临时登记的探测端点。
    let mut member_relay_addr = None;
    let _member_relay = match mesh.serve_relay {
        None => None,
        Some(bind) => {
            let relay = spawn_member_relay(bind, mesh.serve_relay_fallback, transport.admission()).await?;
            if let Some(addr) = relay.addr() {
                eprintln!("nexus daemon: 成员中继在 http://{addr}（只准入名册成员；用 nexus relay add --served-by 加入候选池）");
                member_relay_addr = Some(addr.to_string());
            }
            Some(relay)
        }
    };
    if let Some(bind) = mesh.transit_udp {
        let local = match transport.serve_transit_udp(bind, mesh.transit_udp_public.clone()).await {
            Ok(local) => Some(local),
            // 默认端口被占用（例如同机第二个节点）：换随机端口，局域网和端口保持型 NAT 仍可用。
            Err(e) if mesh.transit_udp_fallback => {
                let any = std::net::SocketAddr::new(bind.ip(), 0);
                match transport.serve_transit_udp(any, mesh.transit_udp_public.clone()).await {
                    Ok(local) => Some(local),
                    Err(e2) => {
                        eprintln!("nexus daemon: 转接 UDP 数据面没有打开（{e}；{e2}），转接只走可靠流");
                        None
                    }
                }
            }
            Err(e) => return Err(e),
        };
        if let Some(local) = local {
            eprintln!("nexus daemon: 转接 UDP 数据面在 {local}（公网服务器要放行这个 UDP 端口；--transit-udp off 关闭）");
        }
    }
    let mut diag_config = diag_config;
    diag_config["node"] = nexus_fabric::diag::json!(nexus_fabric::Transport::node_id(&transport).short());
    diag_config["name"] = nexus_fabric::diag::json!(name);
    nexus_fabric::diag::emit("daemon.start", diag_config);
    // Local administrator opt-in file; embedded clients never load it.
    let authority_config = if load_authority_config {
        use std::io::Read;
        match std::fs::File::open(data_dir.join("task-authority.json")) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
                if bytes.len() > 64 * 1024 { return Err(io::Error::other("Task Authority configuration too large")); }
                Some(serde_json::from_slice(&bytes).map_err(|_| io::Error::other("Invalid Task Authority configuration"))?)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        }
    } else { None };
    let node = Node::new_with_task_authority(transport, system, &name, job_admission_budget, authority_config)?;
    if job_admission_budget {
        eprintln!("nexus daemon: experimental job admission budget enabled (64 MiB total / 16 MiB owner; no automatic byte eviction)");
    }
    node.set_power_policy(match power_mode {
        Some(mode) => nexus_net_core::power::PowerPolicy::for_mode(mode),
        None => nexus_net_core::power::PowerPolicy::desktop_default(),
    });
    // R188：电脑和服务器上的 daemon 默认承担转接（手机应用默认不承担）；nexus transit disable 显式关掉的优先。
    node.set_transit_default(true);
    // 同机归属与能力标签（R148）：不进名册，只在节点自述里。
    node.set_machine_id(machine_id());
    if let Some(label) = &host.host_group {
        node.set_host_group(label).map_err(|e| io::Error::other(e.message))?;
    }
    if let Some(url) = &host.anchor_url {
        node.mark_anchor(url);
    }
    if let Some(addr) = &member_relay_addr {
        node.mark_member_relay(addr);
    }
    // 本机网段自检（R149）：读系统路由表，找出与 Nexus 网段重叠的路由（例如 Clash 的 TUN）。
    node.set_route_source(Box::new(system_routes));
    // 启动参数与待重启标记（R154）：每次读取时按安装记录与可执行文件判断。
    if let Some(params) = host.launch.clone() {
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let source = crate::launch::source(params, abs_dir.clone(), nexus_core_proto::Timestamp(started));
        node.set_launch_source(Box::new(source));
    }
    if mesh.gateway {
        node.enable_gateway();
    }
    if exit_to_own_addresses {
        node.allow_exit_to_own_addresses();
    }

    // R413：可选双轨 Mesh v2 接入（默认 Legacy 零改动；开启后在绑定控制套接字前完成 fail-closed 鉴权与启动）。
    let mut mesh_v2_handle = if mesh.mesh_v2.backend == crate::mesh_v2::TransportBackend::MeshV2 {
        let handle = crate::mesh_v2::MeshV2Handle::start(data_dir, &mesh.mesh_v2).await?;
        let vaddr = handle.virtual_address();
        let v4 = std::net::Ipv4Addr::from(vaddr.ipv4.0).to_string();
        let v6 = std::net::Ipv6Addr::from(vaddr.ipv6.0).to_string();
        node.add_listener("mesh_v2", &handle.listen_addr().to_string(), &["mesh-v2"]);
        if let Some(proxy_addr) = handle.proxy_listen_addr() {
            node.add_listener("mesh_v2_proxy", &proxy_addr.to_string(), &["socks5", "http"]);
        }
        if let Some(dns_addr) = handle.dns_listen_addr() {
            node.add_listener("mesh_v2_dns", &dns_addr.to_string(), &["dns"]);
        }
        nexus_fabric::diag::emit(
            "daemon.mesh_v2.start",
            nexus_fabric::diag::json!({
                "udp": handle.listen_addr().to_string(),
                "virtual_ipv4": v4,
                "virtual_ipv6": v6,
                "roster_version": handle.roster_version(),
                "proxy": handle.proxy_listen_addr().map(|a| a.to_string()),
                "dns": handle.dns_listen_addr().map(|a| a.to_string()),
                "tun": handle.tun_name(),
            }),
        );
        eprintln!(
            "nexus daemon: Mesh v2 已启用（UDP {}，虚拟地址 {} / {}）",
            handle.listen_addr(),
            v4,
            v6
        );
        Some(handle)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let platform = {
        let managed_tun = if managed_services.is_empty() {
            None
        } else {
            let pool = match &tun {
                Some(Tun::Named { pool, .. } | Tun::Device { pool, .. }) => pool.clone(),
                None => parse_tun_net("198.18.0.0/16").expect("default FakeIP range"),
            };
            let entry = node.enable_tun("managed-services", pool.clone());
            Some((pool, entry))
        };
        let local = crate::linux_management::platform(
            managed_services,
            managed_tun.as_ref().map(|(pool, entry)| (pool, entry.clone())),
        )?;
        Some(platform.unwrap_or(local))
    };
    // R190：远程 `manage hits` 的数据提供者——runtime 不知道 data_dir，由 daemon 注入
    // 直读本机 proxy-engine/hits.json 快照的读取函数（同进程时为 supervisor 的最新数据）。
    let hits_dir = data_dir.to_path_buf();
    let proxy_dir = data_dir.to_path_buf();
    let platform = platform
        .unwrap_or_else(|| {
            ManagedPlatform::new(
                nexus_runtime::node_management::ManagedPlatformSnapshot::default,
                |_| {
                    Err(nexus_wire::WireError::new(
                        nexus_wire::ErrorCode::InvalidState,
                        "目标设备没有启用应用流量接管",
                    ))
                },
            )
        })
        .with_subscription_hits(move |limit| {
            crate::proxy_engine::subscription_hits_wire(&hits_dir, limit)
        })
        // R273/F22③：远程 `manage state --view proxy` 的本机状态提供者（含异步控制面查询）。
        .with_proxy_status(move || {
            let dir = proxy_dir.clone();
            Box::pin(async move { crate::proxy_engine::remote_observation(&dir).await })
        });
    node.set_managed_platform(platform);
    node.reconcile_managed_capture_startup()
        .map_err(|error| io::Error::other(error.message))?;

    // 虚拟网卡先于控制套接字：控制套接字出现时完整节点已经可用。
    // 名字解析配置（macOS、Windows）在常驻程序正常退出时撤掉：守卫活到本函数结束。
    let mut _resolver = None;
    match tun {
        None => {}
        Some(Tun::Named { name: dev, pool }) => {
            let entry = node.enable_tun(&dev, pool.clone());
            let (actual, guard) =
                tun::start(&dev, &pool, entry).map_err(|e| io::Error::other(format!("无法建虚拟网卡 {dev}（需要管理员权限）：{e}")))?;
            if actual != dev {
                node.enable_tun(&actual, pool.clone());
            }
            _resolver = Some(guard);
            let (net, prefix) = pool.network();
            eprintln!("nexus daemon: 完整节点：虚拟网卡 {actual}，网段 {net}/{prefix}，名字服务 {}", pool.dns());
        }
        Some(Tun::Device {
            device,
            label,
            pool,
            app_router,
            on_traffic,
        }) => {
            let entry = node.enable_tun(&label, pool.clone());
            tun::run_stack(device, &pool, entry, app_router, on_traffic)?;
            eprintln!(
                "nexus daemon: 完整节点：虚拟网卡 {label}，名字服务 {}",
                pool.dns()
            );
        }
    }

    // 本人入口：只有数据目录的主人能连。
    let socket = data_dir.join("ctl.sock");
    let mut listener = ctl_endpoint::bind(&socket, CtlKind::Owner).await?;
    let abs = |p: &std::path::Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()).display().to_string();
    node.add_listener("control", &abs(&socket), &["nexus-ctl"]);

    // agent 入口：本机任何账号都能连上，但只接受 agent 凭据。
    let agent_listener = if ctl_endpoint::owner_loopback_only() {
        None
    } else {
        let listener = ctl_endpoint::bind(agent_socket, CtlKind::Agent).await?;
        node.add_listener("agent", &abs(agent_socket), &["nexus-ctl"]);
        Some(listener)
    };

    // 统一的 shutdown token：所有独立 spawn 任务（accept 循环、beacon、confirm_upgrade 等）
    // 都监听它，daemon 主循环 select! 退出时触发它。避免 spawn 任务在进程生命周期内无差别泄漏。
    // tokio 1.x 的 Notify 没有同步 is_notified()，所以搭配 AtomicBool 做循环头快速检查。
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    if let Some(listener) = proxy {
        let entry = node.proxy_entry();
        if let Ok(a) = listener.local_addr() {
            eprintln!("nexus daemon: 统一入口 {a}（SOCKS5 / HTTP 代理）");
            node.add_listener("unified_entry", &a.to_string(), &["socks5", "http"]);
        }
        let shutdown_notify = shutdown_notify.clone();
        let shutdown_flag = shutdown_flag.clone();
        tokio::spawn(async move {
            loop {
                if shutdown_flag.load(Ordering::Acquire) { return; }
                tokio::select! {
                    _ = shutdown_notify.notified() => return,
                    result = listener.accept() => {
                        match result {
                            Ok((stream, _)) => {
                                let _ = stream.set_nodelay(true);
                                if entry.send(Box::new(stream)).is_err() {
                                    return;
                                }
                            }
                            Err(e) => {
                                eprintln!("nexus daemon: 统一入口 accept 出错：{e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
    }

    let (tx, mut rx) = mpsc::channel::<CtlCall>(64);
    let (reexec_tx, mut reexec_rx) = mpsc::channel::<PathBuf>(1);
    let (engine_stop_tx, engine_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let engine_task = tokio::spawn(crate::proxy_engine::run_supervisor(
        data_dir.to_path_buf(),
        tx.clone(),
        engine_stop_rx,
    ));
    let ask_tx = tx.clone();
    // 刚升级过（M7.3）：确认新版本连得上网络，连不上就换回。
    // confirm_upgrade 生命周期较短、自己会检查 daemon 是否还活着，不绑定 shutdown。
    tokio::spawn(confirm_upgrade(data_dir.to_path_buf(), tx.clone(), reexec_tx.clone()));
    // 主循环卡死看门狗（#174）：自检连续答不上就退出进程，让服务管理器重新拉起，而不是活着却不应答。
    stall::start(tx.clone());
    let owner_dir = data_dir.to_path_buf();
    let owner_reexec = reexec_tx.clone();
    let owner_tx = tx.clone();
    {
        let shutdown_notify = shutdown_notify.clone();
        let shutdown_flag = shutdown_flag.clone();
        tokio::spawn(async move {
            loop {
                if shutdown_flag.load(Ordering::Acquire) { return; }
                tokio::select! {
                    _ = shutdown_notify.notified() => return,
                    result = listener.accept() => {
                        match result {
                            Ok(stream) => {
                                tokio::spawn(serve_ctl(stream, owner_tx.clone(), false, Some(owner_dir.clone()), Some(owner_reexec.clone())));
                            }
                            Err(e) => {
                                eprintln!("nexus daemon: 控制入口 accept 出错：{e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
    }
    if let Some(mut agent_listener) = agent_listener {
        let agent_tx = tx.clone();
        {
            let shutdown_notify = shutdown_notify.clone();
            let shutdown_flag = shutdown_flag.clone();
            tokio::spawn(async move {
                loop {
                    if shutdown_flag.load(Ordering::Acquire) { return; }
                    tokio::select! {
                        _ = shutdown_notify.notified() => return,
                        result = agent_listener.accept() => {
                            match result {
                                Ok(stream) => {
                                    tokio::spawn(serve_ctl(stream, agent_tx.clone(), true, None, None));
                                }
                                Err(e) => {
                                    eprintln!("nexus daemon: agent 入口 accept 出错：{e}");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            });
        }
    }

    // LAN Gateway 的局域网广播（R135）：只在网关打开时广播（daemon --gateway 或 nexus gateway on）。
    {
        let beacon_tx = ask_tx.clone();
        let beacon_name = name.clone();
        let shutdown_notify = shutdown_notify.clone();
        let shutdown_flag = shutdown_flag.clone();
        tokio::spawn(async move {
            let mut sock = None;
            loop {
                if shutdown_flag.load(Ordering::Acquire) { return; }
                tokio::select! {
                    _ = tokio::time::sleep(crate::gateway_beacon::EVERY_BEACON) => {}
                    _ = shutdown_notify.notified() => return,
                }
                let req = CtlRequest::Connectivity(nexus_wire::connectivity::ConnectivityCtl::GatewayTicket);
                let Some(CtlResponse::Connectivity(nexus_wire::connectivity::ConnectivityCtlResponse::GatewayTicket {
                    ticket,
                    enabled: true,
                    ..
                })) = ask(&beacon_tx, req).await
                else {
                    continue;
                };
                if sock.is_none() {
                    sock = crate::gateway_beacon::sender().await.ok();
                }
                if let Some(s) = &sock {
                    crate::gateway_beacon::announce(s, &beacon_name, &ticket).await;
                }
            }
        });
    }

    let mut pending_reexec = None;
    let result = tokio::select! {
        r = node.run(&mut rx) => r,
        Some(exe) = reexec_rx.recv() => {
            pending_reexec = Some(exe);
            Ok(())
        }
        _ = stop => Ok(()),
    };
    // 通知所有独立 spawn 任务尽快退出，让下次重启时没有残留。
    shutdown_flag.store(true, Ordering::SeqCst);
    shutdown_notify.notify_waiters();
    nexus_fabric::diag::emit(
        "daemon.stop",
        nexus_fabric::diag::json!({
            "reason": match (&result, &pending_reexec) {
                (_, Some(_)) => "升级后重新启动".to_string(),
                (Ok(()), None) => "收到停止请求".to_string(),
                (Err(e), None) => format!("出错：{e}"),
            },
        }),
    );
    {
        use crate::last_exit::{mark, stop_signal, Reason};
        match (&result, &pending_reexec) {
            (_, Some(_)) => mark(Reason::Upgrade, None),
            (Err(e), None) => mark(Reason::Error, Some(e.to_string())),
            (Ok(()), None) => mark(stop_signal::reason().unwrap_or(Reason::CleanStop), None),
        }
    }
    if let Some(handle) = mesh_v2_handle.as_mut() {
        handle.shutdown().await;
    }
    let _ = engine_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), engine_task).await;
    if !ctl_endpoint::owner_loopback_only() {
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(agent_socket);
    }
    if let Some(exe) = pending_reexec {
        let e = crate::upgrade::reexec(&exe);
        eprintln!("nexus daemon: 无法重新启动：{e}");
        return Err(e);
    }
    result
}

/// 没有指定名字时用主机名。Windows 上没有 /etc/hostname，用 COMPUTERNAME。
fn default_node_name() -> Option<String> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// 等到收到 SIGINT 或 SIGTERM。
pub async fn signalled() {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => crate::last_exit::stop_signal::set_interrupt(),
        _ = terminate() => crate::last_exit::stop_signal::set_terminate(),
    }
}

async fn terminate() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    }
    // Windows 只支持 Ctrl+C（控制台控制事件），上面的 select 已经覆盖。
    #[cfg(windows)]
    {
        std::future::pending().await
    }
}

/// 升级前检查新版本（`nexus daemon --preflight`，M7.3）：读得了本机的数据目录。
pub fn preflight(data_dir: &std::path::Path) -> io::Result<()> {
    if !data_dir.exists() {
        return Ok(());
    }
    let system = RealSystem::new(data_dir)?;
    load_or_create_device_key(&system)?;
    Ok(())
}

/// 向节点问一个问题，取第一个回答。
async fn ask(tx: &mpsc::Sender<CtlCall>, req: CtlRequest) -> Option<CtlResponse> {
    let (call, mut client) = ctl_session(req, None);
    tx.send(call).await.ok()?;
    client.rx.recv().await
}

/// 现在在线的其他设备的名字。
async fn online_peers(tx: &mpsc::Sender<CtlCall>) -> Vec<String> {
    // R281 豁免：升级确认是显式、有截止时间（`confirm_ms`，每 2 秒查一次）的一次性事件，
    // 桌面/服务器也没有省电诉求。必须用不受后台失败退避限制的 `List`（ProbeMode::Explicit）；
    // 若走 `BackgroundList`，对等机在确认窗口内先失败进入 15s→300s 退避后再上线，
    // 探测会被推迟到退避到期，最坏被误判「没连上」而触发伪回滚。
    match ask(tx, CtlRequest::List).await {
        Some(CtlResponse::List(entries)) => entries.into_iter().filter(|e| !e.is_self && e.report.online).map(|e| e.report.name).collect(),
        _ => Vec::new(),
    }
}

/// 升级相关的本机请求（M7.3）：由这里处理，不进节点。返回回应，以及回应之后要执行的二进制。
async fn handle_upgrade(req: &CtlRequest, data_dir: &std::path::Path, tx: &mpsc::Sender<CtlCall>) -> (CtlResponse, Option<PathBuf>) {
    match req {
        CtlRequest::UpgradeStatus => {
            let report = crate::upgrade::load(data_dir).map(|s| s.report()).unwrap_or(nexus_wire::UpgradeReport {
                state: "none".into(),
                from: String::new(),
                to: String::new(),
                exe: String::new(),
                message: String::new(),
                id: 0,
            });
            (CtlResponse::Upgrade(report), None)
        }
        CtlRequest::UpgradeRollback => {
            let Some(mut state) = crate::upgrade::load(data_dir).filter(|s| s.prev.exists()) else {
                return (CtlResponse::Error(WireError::new(ErrorCode::InvalidState, "没有可以换回的上一个版本")), None);
            };
            if let Err(e) = crate::upgrade::restore(&mut state, data_dir, "手动换回") {
                return (CtlResponse::Error(WireError::new(ErrorCode::Internal, format!("换不回去：{e}"))), None);
            }
            let exe = state.exe.clone();
            (CtlResponse::Upgrade(state.report()), Some(exe))
        }
        CtlRequest::Upgrade { file, confirm_ms, force } => {
            if !cfg!(any(unix, windows)) {
                return (CtlResponse::Error(WireError::new(ErrorCode::InvalidState, "这个系统上还不支持 nexus upgrade：手动换二进制再重启服务")), None);
            }
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => return (CtlResponse::Error(WireError::new(ErrorCode::Internal, format!("不知道本机的二进制在哪：{e}"))), None),
            };
            let peers = online_peers(tx).await;
            let file = PathBuf::from(file);
            let (exe2, dir) = (exe.clone(), data_dir.to_path_buf());
            let (confirm_ms, force) = (*confirm_ms, *force);
            let installed = tokio::task::spawn_blocking(move || crate::upgrade::install(&file, &exe2, &dir, peers, confirm_ms, force)).await;
            match installed {
                Ok(Ok(state)) => (CtlResponse::Upgrade(state.report()), Some(exe)),
                Ok(Err(e)) => (CtlResponse::Error(e), None),
                Err(e) => (CtlResponse::Error(WireError::new(ErrorCode::Internal, e.to_string())), None),
            }
        }
        _ => (CtlResponse::Error(WireError::new(ErrorCode::Internal, "不是升级请求")), None),
    }
}

/// 新版本启动时：按 `upgrade.json` 确认（M7.3）。
async fn confirm_upgrade(data_dir: PathBuf, tx: mpsc::Sender<CtlCall>, reexec_tx: mpsc::Sender<PathBuf>) {
    use crate::upgrade;
    let Some(mut state) = upgrade::load(&data_dir).filter(|s| s.state == "pending") else { return };
    state.attempts += 1;
    let _ = upgrade::save(&data_dir, &state);
    let roll_back = |mut state: upgrade::UpgradeState, why: String| {
        let dir = data_dir.clone();
        let reexec_tx = reexec_tx.clone();
        async move {
            eprintln!("nexus daemon: {why}，换回 {}", state.from);
            if upgrade::restore(&mut state, &dir, &why).is_ok() {
                let _ = reexec_tx.send(state.exe).await;
            }
        }
    };
    if state.attempts > upgrade::MAX_ATTEMPTS {
        let why = format!("新版本 {} 启动了 {} 次都没有确认", state.to, upgrade::MAX_ATTEMPTS);
        return roll_back(state, why).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(state.confirm_ms);
    loop {
        let online = online_peers(&tx).await;
        if state.peers.is_empty() || online.iter().any(|p| state.peers.contains(p)) {
            state.state = "confirmed".into();
            state.message = match online.first() {
                Some(p) => format!("新版本连上了 {p}"),
                None => "升级前没有在线的设备，没有检查网络".into(),
            };
            let _ = upgrade::save(&data_dir, &state);
            eprintln!("nexus daemon: 升级到 {} 已确认（{}）", state.to, state.message);
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let secs = state.confirm_ms / 1000;
            let why = format!("升级到 {} 之后 {secs} 秒内连不上升级前在线的设备（{}）", state.to, state.peers.join("、"));
            return roll_back(state, why).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// 常驻程序一侧：读出请求，开一个会话交给节点，然后在套接字和会话之间双向转发。
/// `owner_dir`：本人入口时是数据目录（升级请求要用）。
async fn serve_ctl(
    mut stream: BoxedCtlStream,
    tx: mpsc::Sender<CtlCall>,
    agent_only: bool,
    owner_dir: Option<PathBuf>,
    reexec_tx: Option<mpsc::Sender<PathBuf>>,
) {
    // 连上却迟迟不说话的客户端不能一直占着入口（Windows 命名管道实例有上限，#174）。
    let Ok(Ok(hello)) = tokio::time::timeout(HELLO_TIMEOUT, read_msg::<_, CtlHello>(&mut stream)).await else { return };
    if agent_only && hello.agent.is_none() {
        let e = WireError::new(ErrorCode::Denied, "agent 入口只接受 agent 凭据（--agent 或 NEXUS_AGENT）");
        let _ = write_msg(&mut stream, &CtlResponse::Error(e)).await;
        let _ = stream.shutdown().await;
        return;
    }
    if matches!(hello.request, CtlRequest::Upgrade { .. } | CtlRequest::UpgradeStatus | CtlRequest::UpgradeRollback) {
        let (resp, then) = match (&owner_dir, &hello.agent) {
            (Some(dir), None) => handle_upgrade(&hello.request, dir, &tx).await,
            _ => (CtlResponse::Error(WireError::new(ErrorCode::Denied, "只有本人能升级常驻程序")), None),
        };
        let _ = write_msg(&mut stream, &resp).await;
        let _ = stream.shutdown().await;
        if let (Some(exe), Some(reexec_tx)) = (then, reexec_tx) {
            // 命令行收到回答后再通知主循环清理并重新执行新的二进制。
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = reexec_tx.send(exe).await;
        }
        return;
    }
    let (call, mut client) = ctl_session(hello.request, hello.agent);
    if tx.send(call).await.is_err() {
        return;
    }
    let (rd, mut wr) = tokio::io::split(stream);
    let inputs = client.tx;
    let forward_inputs = async move {
        let mut reader = FrameReader::new(rd);
        while let Ok(Some(input)) = reader.next::<Input>().await {
            if inputs.send(input).await.is_err() {
                return;
            }
        }
        // 命令行断开：通道随 `inputs` 一起关闭，节点会把它当作取消。
    };
    let forward_responses = async move {
        while let Some(resp) = client.rx.recv().await {
            if write_msg(&mut wr, &resp).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    };
    // 节点答完（回应通道关闭）就整条断开，不再等命令行先断：Windows 命名管道没有半关闭，
    // 本端 `shutdown` 不会让对方读到结尾，两边会互等，管道实例越积越多直到耗尽（#174）。
    // 命令行先断开输入时照旧把回应送完。
    let inputs_then_wait = async move {
        forward_inputs.await;
        std::future::pending::<()>().await
    };
    tokio::select! {
        _ = forward_responses => {}
        _ = inputs_then_wait => {}
    }
}

/// 等客户端第一条消息（hello）的上限。
const HELLO_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(10)
};

/// 主循环卡死看门狗（#174）。
///
/// 运行时是单线程的：任何一处阻塞或死锁都会让整个常驻程序既不应答本机命令、也不应答网络，
/// 进程却还活着，服务管理器以为一切正常。这里用运行时里的任务定期经主循环问一次本机状态，
/// 另起一个系统线程看最近一次答上的时间；超过上限就记一条诊断并退出，交给服务管理器重启。
pub(crate) mod stall {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    use std::time::Instant;

    /// 自检间隔。
    pub const PROBE_EVERY: Duration = Duration::from_secs(15);
    /// 默认多久答不上算卡死。`NEXUS_STALL_EXIT_SECS` 可改，`0` 关闭。
    pub const DEFAULT_LIMIT: Duration = Duration::from_secs(180);

    static START: OnceLock<Instant> = OnceLock::new();
    /// 最近一次自检答上时，距 `START` 的毫秒数。
    static LAST_OK_MS: AtomicU64 = AtomicU64::new(0);

    fn now_ms() -> u64 {
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    /// 由环境变量得出上限；`None` 表示关闭。
    pub fn limit_from(var: Option<&str>) -> Option<Duration> {
        match var.map(str::trim) {
            None | Some("") => Some(DEFAULT_LIMIT),
            Some(v) => match v.parse::<u64>() {
                Ok(0) => None,
                Ok(secs) => Some(Duration::from_secs(secs.max(30))),
                Err(_) => Some(DEFAULT_LIMIT),
            },
        }
    }

    /// 距最近一次答上已经超过上限。
    pub fn stalled(last_ok_ms: u64, now_ms: u64, limit: Duration) -> bool {
        now_ms.saturating_sub(last_ok_ms) > limit.as_millis() as u64
    }

    /// 看门狗线程的检查间隔。
    const WATCH_EVERY: Duration = Duration::from_secs(5);

    /// 两次检查之间远超间隔：进程整体被挂起过（休眠、调试器），期间没机会自检。
    pub fn resumed_from_suspend(prev_tick_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(prev_tick_ms) > 6 * WATCH_EVERY.as_millis() as u64
    }

    pub fn start(tx: mpsc::Sender<CtlCall>) {
        let Some(limit) = limit_from(std::env::var("NEXUS_STALL_EXIT_SECS").ok().as_deref()) else {
            return;
        };
        LAST_OK_MS.store(now_ms(), Ordering::Relaxed);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(PROBE_EVERY).await;
                if let Ok(Some(_)) =
                    tokio::time::timeout(PROBE_EVERY, ask(&tx, CtlRequest::Status)).await
                {
                    LAST_OK_MS.store(now_ms(), Ordering::Relaxed);
                }
            }
        });
        let _ = std::thread::Builder::new()
            .name("nexus-stall-watchdog".into())
            .spawn(move || {
                let mut prev_tick = now_ms();
                loop {
                    std::thread::sleep(WATCH_EVERY);
                    let now = now_ms();
                    // 看门狗自己也睡过了头：整机休眠/挂起刚恢复，不是主循环卡住，从现在重新计时。
                    if resumed_from_suspend(prev_tick, now) {
                        LAST_OK_MS.store(now, Ordering::Relaxed);
                    }
                    prev_tick = now;
                    let last = LAST_OK_MS.load(Ordering::Relaxed);
                    if stalled(last, now, limit) {
                        exit_stalled(now - last);
                    }
                }
            });
    }

    /// 记下原因后退出。卡住的线程可能正拿着日志或标准错误的锁，所以写日志放到另一个线程，最多等两秒。
    fn exit_stalled(silent_ms: u64) -> ! {
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let _ = std::thread::Builder::new()
            .name("nexus-stall-report".into())
            .spawn(move || {
                crate::last_exit::mark(
                    crate::last_exit::Reason::StallWatchdog,
                    Some(format!("主循环 {} 秒没有应答", silent_ms / 1000)),
                );
                nexus_fabric::diag::emit(
                    "daemon.stall",
                    nexus_fabric::diag::json!({ "silent_ms": silent_ms, "action": "exit" }),
                );
                eprintln!(
                    "nexus daemon: 主循环 {} 秒没有应答，退出以便服务管理器重启（#174）",
                    silent_ms / 1000
                );
                let _ = done_tx.send(());
            });
        let _ = done_rx.recv_timeout(Duration::from_secs(2));
        std::process::exit(70)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn stall_limit_and_decision() {
            assert_eq!(limit_from(None), Some(DEFAULT_LIMIT));
            assert_eq!(limit_from(Some("0")), None);
            assert_eq!(
                limit_from(Some("5")),
                Some(Duration::from_secs(30)),
                "过短的上限会误杀，最少 30 秒"
            );
            assert_eq!(limit_from(Some("600")), Some(Duration::from_secs(600)));
            assert_eq!(limit_from(Some("x")), Some(DEFAULT_LIMIT));
            assert!(!stalled(1_000, 181_000, DEFAULT_LIMIT));
            assert!(stalled(1_000, 181_001, DEFAULT_LIMIT));
            assert!(
                !stalled(5_000, 1_000, DEFAULT_LIMIT),
                "时间不会倒退，但也不能因此误判"
            );
            assert!(!resumed_from_suspend(0, 5_200));
            assert!(
                resumed_from_suspend(0, 40_000),
                "笔记本合盖休眠后醒来不能当成卡死"
            );
        }
    }
}

#[cfg(test)]
mod ctl_close_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// #174：节点答完后，常驻程序一侧要主动断开整条连接；命令行一侧不半关闭（Windows 命名管道做不到）也能读到结尾。
    #[tokio::test]
    async fn serve_ctl_closes_after_node_answers_without_client_half_close() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (tx, mut rx) = mpsc::channel::<CtlCall>(4);
        let serving = tokio::spawn(serve_ctl(Box::new(server), tx, false, None, None));
        write_msg(
            &mut client,
            &CtlHello {
                agent: None,
                request: CtlRequest::Status,
            },
        )
        .await
        .unwrap();
        let (req, _agent, ctl) = rx.recv().await.unwrap();
        assert!(matches!(req, CtlRequest::Status));
        ctl.tx
            .send(CtlResponse::Error(WireError::new(ErrorCode::Internal, "x")))
            .await
            .unwrap();
        drop(ctl);
        // 客户端从不 shutdown，也不断开；服务端仍应写完回应后关闭。
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("服务端没有主动断开：Windows 上管道实例会泄漏")
            .unwrap();
        assert!(!buf.is_empty(), "回应要先送到");
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .unwrap()
            .unwrap();
    }

    /// 连上不说话的客户端在 hello 超时后被断开，不一直占着入口。
    #[tokio::test]
    async fn serve_ctl_drops_silent_client() {
        let (_client, server) = tokio::io::duplex(1024);
        let (tx, _rx) = mpsc::channel::<CtlCall>(4);
        let serving = tokio::spawn(serve_ctl(Box::new(server), tx, false, None, None));
        tokio::time::sleep(HELLO_TIMEOUT + Duration::from_secs(1)).await;
        assert!(serving.is_finished());
    }

}

#[cfg(test)]
mod mix_tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // covers: R127, R291 F291-1, F291-2
    #[test]
    fn relay_public_fallback_default_and_switch_matrix() {
        // 注入本地“公共后备”URL 避免测试访问公网；真实产品默认是 4 个 iroh 公共地区地址。
        let fallback = strings(&[
            "http://127.0.0.1:4001",
            "http://127.0.0.1:4002",
            "http://127.0.0.1:4003",
            "http://127.0.0.1:4004",
        ]);
        let on = |r: &[String]| parse_relay_with(r, true, &fallback).unwrap();
        let off = |r: &[String]| parse_relay_with(r, false, &fallback).unwrap();
        // 未给中继：on 纯公共 Default；off 不注入 -> Disabled。
        assert_eq!(on(&[]), Relay::Default);
        assert_eq!(off(&[]), Relay::Disabled);
        // 只给 default（或重复）：on/off 都保持显式公共 Relay::Default。
        assert_eq!(on(&strings(&["default"])), Relay::Default);
        assert_eq!(off(&strings(&["default"])), Relay::Default);
        assert_eq!(off(&strings(&["default", "default"])), Relay::Default);
        // 只给自建：on 必须产出含公共后备的 Pool（不是会丢后备的 Custom）；off 保持原语义。
        let own = strings(&["https://relay-a.example"]);
        let Relay::Pool(pool) = on(&own) else { panic!("on + 自建应为含公共后备的池") };
        assert_eq!(pool[0], "https://relay-a.example");
        assert_eq!(pool.len(), 5);
        assert!(fallback.iter().all(|u| pool.contains(u)));
        assert_eq!(off(&own), Relay::Custom("https://relay-a.example".to_string()));
        let own2 = strings(&["https://relay-a.example", "https://relay-b.example"]);
        let Relay::Pool(pool_on) = on(&own2) else { panic!("多自建 on 应入池") };
        assert_eq!(&pool_on[..2], &own2[..], "on 只追加公共后备，不改变自有顺序");
        assert_eq!(pool_on.len(), 6);
        assert_eq!(off(&own2), Relay::Pool(own2.clone()));
        // default + 自建混写：公共与自建都在，去重；on/off 一致保留显式 default。
        let mixed = strings(&["default", "https://relay-a.example"]);
        let Relay::Pool(pool_on) = on(&mixed) else { panic!("default+自建 on 应入池") };
        let Relay::Pool(pool_off) = off(&mixed) else { panic!("default+自建 off 应入池") };
        assert_eq!(pool_on.len(), 5);
        assert_eq!(pool_off.len(), 5);
        assert!(pool_on.contains(&"https://relay-a.example".to_string()));
        assert_eq!(
            &pool_on[..4],
            &fallback[..],
            "default 展开公共顺序兼容旧写法"
        );
        let reversed = strings(&["https://relay-a.example", "default", "https://relay-a.example"]);
        let Relay::Pool(pool) = on(&reversed) else { panic!() };
        assert_eq!(pool.first().map(String::as_str), Some("https://relay-a.example"));
        assert_eq!(pool.len(), 5, "重复的自建只留一个，公共不重复");
        // 显式公共 URL：on 补齐其余公共地区并去重；off 只保留显式 URL（以公共后备档入池）。
        let explicit = strings(&["http://127.0.0.1:4002"]);
        let Relay::Pool(pool_on) = on(&explicit) else { panic!() };
        assert_eq!(pool_on.len(), 4);
        assert!(fallback.iter().all(|u| pool_on.contains(u)));
        assert_eq!(off(&explicit), Relay::Pool(strings(&["http://127.0.0.1:4002"])));
        let explicit_with_default = strings(&["default", "http://127.0.0.1:4002"]);
        let Relay::Pool(pool) = on(&explicit_with_default) else { panic!() };
        assert_eq!(pool.len(), 4, "显式公共 URL 与 default 展开不重复");
        // disabled 只能单独用；on/off 都永不复活。
        assert_eq!(on(&strings(&["disabled"])), Relay::Disabled);
        assert_eq!(off(&strings(&["disabled"])), Relay::Disabled);
        assert_eq!(off(&strings(&["disabled", "disabled"])), Relay::Disabled);
        assert!(parse_relay_with(&strings(&["disabled", "http://127.0.0.1:4001"]), true, &fallback).is_err());
        assert!(parse_relay_with(&strings(&["default", "disabled"]), false, &fallback).is_err());
        // 开关解析优先级 CLI > env > 默认 on；非法值报错。
        assert_eq!(resolve_public_relay_fallback(None, None), Ok(true));
        assert_eq!(resolve_public_relay_fallback(Some("off"), Some("on")), Ok(false));
        assert_eq!(resolve_public_relay_fallback(None, Some("off")), Ok(false));
        assert!(resolve_public_relay_fallback(Some("maybe"), None).is_err());
        assert!(resolve_public_relay_fallback(None, Some("0")).is_err());
    }

    // covers: R291 F291-2, F291-3
    #[test]
    fn connection_json_explicit_fallback_and_override_contract() {
        // 缺省 JSON 用默认 true；旧自定义迁移/显式关闭 false 落到核心配置。
        let cfg = connection_json_transport_config(r#"{"relay_candidates":[]}"#, false, true).unwrap();
        assert!(cfg.public_relay_fallback);
        assert_eq!(cfg.relay, Relay::Default);
        let cfg = connection_json_transport_config(
            r#"{"relay_candidates":["https://signal.example"],"relay_public_fallback":true}"#,
            false,
            true,
        )
        .unwrap();
        assert!(cfg.public_relay_fallback);
        let Relay::Pool(pool) = cfg.relay else { panic!("自建 + 公共后备应入池") };
        assert_eq!(pool[0], "https://signal.example");
        assert!(pool.len() >= 5);
        let cfg = connection_json_transport_config(
            r#"{"relay_candidates":["https://signal.example"],"relay_public_fallback":false}"#,
            false,
            true,
        )
        .unwrap();
        assert!(!cfg.public_relay_fallback);
        assert_eq!(cfg.relay, Relay::Custom("https://signal.example".into()));
        // false 且候选为空 -> disabled，不重新种入公共。
        let cfg = connection_json_transport_config(
            r#"{"relay_candidates":[],"relay_public_fallback":false}"#,
            false,
            true,
        )
        .unwrap();
        assert!(!cfg.public_relay_fallback);
        assert_eq!(cfg.relay, Relay::Disabled);
        // 自动化 relayOverride 精确生效：URL 为显式单一选择，不自动追加公共。
        let cfg = connection_json_transport_config(
            r#"{"relay_candidates":["https://signal.example"],"relay_public_fallback":true,"relayOverride":"http://127.0.0.1:4444"}"#,
            false,
            true,
        )
        .unwrap();
        assert_eq!(cfg.relay, Relay::Custom("http://127.0.0.1:4444".into()));
        assert!(!cfg.public_relay_fallback);
        let cfg = connection_json_transport_config(
            r#"{"relayOverride":"disabled","relay_public_fallback":true}"#,
            false,
            true,
        )
        .unwrap();
        assert_eq!(cfg.relay, Relay::Disabled);
        let cfg = connection_json_transport_config(
            r#"{"relayOverride":"default","relay_public_fallback":false}"#,
            false,
            true,
        )
        .unwrap();
        assert_eq!(cfg.relay, Relay::Default);
        // Android 平台文案用 R285「公共中继后备」开关，不引用 CLI 旗标。
        let android = nexus_core_proto::connectivity::relay_fallback_notice(true, true, 4, "android", false, false, false);
        assert!(android.contains("公共后备中继已开启") && android.contains("公共中继后备") && !android.contains("--public-relay-fallback"));
        let cli = nexus_core_proto::connectivity::relay_fallback_notice(true, true, 4, "cli", false, false, false);
        assert!(cli.contains("公共后备中继已开启") && cli.contains("--public-relay-fallback off") && cli.contains("端到端加密"));
    }

    // covers: R130
    #[test]
    fn rendezvous_default_and_custom_can_mix() {
        let public = nexus_fabric_iroh::rendezvous::DEFAULT_URL.to_string();
        // 没给：保留调用方的默认值。
        assert_eq!(parse_rendezvous(&[]).unwrap(), None);
        // 纯公共 / 纯自建。
        assert_eq!(parse_rendezvous(&strings(&["default"])).unwrap(), Some((Some(public.clone()), Vec::new())));
        assert_eq!(
            parse_rendezvous(&strings(&["https://pkarr.example"])).unwrap(),
            Some((Some("https://pkarr.example".to_string()), Vec::new()))
        );
        // 混用：全部保留，第一个是主碰头服务。
        assert_eq!(
            parse_rendezvous(&strings(&["default", "https://pkarr.example"])).unwrap(),
            Some((Some(public.clone()), strings(&["https://pkarr.example"])))
        );
        assert_eq!(
            parse_rendezvous(&strings(&["https://pkarr.example", "default"])).unwrap(),
            Some((Some("https://pkarr.example".to_string()), vec![public]))
        );
        // disabled 只能单独用；重复写同一个 disabled 容忍。
        assert_eq!(parse_rendezvous(&strings(&["disabled"])).unwrap(), Some((None, Vec::new())));
        assert_eq!(parse_rendezvous(&strings(&["disabled", "disabled"])).unwrap(), Some((None, Vec::new())));
        assert!(parse_rendezvous(&strings(&["disabled", "default"])).is_err());
        assert!(parse_rendezvous(&strings(&["https://pkarr.example", "disabled"])).is_err());
    }
}

#[cfg(test)]
mod power_mode_tests {
    // covers: R281
    use super::*;

    #[test]
    fn mobile_power_mode_is_consumed_by_transport_config_and_desktop_is_unchanged() {
        let mut desktop = transport_config(true, &[], true).unwrap();
        apply_power_mode(&mut desktop, None);
        assert_eq!(desktop.keepalive, None, "桌面/服务器默认必须保持 1s/5s");

        use nexus_net_core::power::PowerMode;
        let mut balanced = transport_config(true, &[], true).unwrap();
        apply_power_mode(&mut balanced, Some(PowerMode::Balanced));
        let k = balanced.keepalive.expect("balanced 档位必须接线到传输层");
        assert_eq!((k.path_keep_alive.as_secs(), k.path_idle_timeout.as_secs()), (25, 125));
        assert_eq!((k.connection_keep_alive.as_secs(), k.connection_idle_timeout.as_secs()), (25, 125));

        let mut powersave = transport_config(true, &[], true).unwrap();
        apply_power_mode(&mut powersave, Some(PowerMode::PowerSave));
        let k = powersave.keepalive.unwrap();
        assert_eq!((k.path_keep_alive.as_secs(), k.path_idle_timeout.as_secs()), (60, 300));

        let mut realtime = transport_config(true, &[], true).unwrap();
        apply_power_mode(&mut realtime, Some(PowerMode::Realtime));
        let k = realtime.keepalive.unwrap();
        assert_eq!((k.path_keep_alive.as_secs(), k.path_idle_timeout.as_secs()), (1, 5));
        assert_eq!((k.connection_keep_alive.as_secs(), k.connection_idle_timeout.as_secs()), (5, 30));
    }

    #[tokio::test]
    async fn upgrade_confirmation_probes_with_explicit_list_not_background() {
        let (tx, mut rx) = mpsc::channel::<CtlCall>(4);
        let waiter = tokio::spawn(async move { online_peers(&tx).await });
        let (req, agent, server) = rx.recv().await.expect("online_peers 应当发起一次控制调用");
        assert!(agent.is_none(), "升级确认由常驻程序本机发起");
        assert!(matches!(req, CtlRequest::List), "升级确认必须走显式 List，不受后台失败退避阻挡：{req:?}");
        server.tx.send(CtlResponse::List(vec![])).await.unwrap();
        assert!(waiter.await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod relay_bind_tests {
    // covers: R271
    use super::*;
    use clap::Parser;

    #[test]
    fn cli_distinguishes_implicit_and_explicit_default() {
        let implicit = crate::Cli::try_parse_from(["nexus", "daemon", "--serve-relay"]).unwrap();
        assert!(matches!(implicit.cmd, crate::Cmd::Daemon { relay_bind: None, .. }));
        let explicit = crate::Cli::try_parse_from(["nexus", "daemon", "--serve-relay", "--relay-bind", "0.0.0.0:3340"]).unwrap();
        assert!(matches!(explicit.cmd, crate::Cmd::Daemon { relay_bind: Some(ref bind), .. } if bind == "0.0.0.0:3340"));
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::AddrNotAvailable, io::ErrorKind::Other] {
            assert!(!member_relay_can_retry(&io::Error::from(kind), true));
        }
    }

    #[tokio::test]
    async fn occupied_port_only_retries_when_implicit() {
        use nexus_fabric_iroh::pool::Admission;

        // Hold a real listening socket on an OS-assigned port: no fixed port dependency.
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied = holder.local_addr().unwrap();
        let admission = Admission::default();
        let error = spawn_member_relay(occupied, false, admission.clone()).await.err().expect("explicit bind must fail");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains("--relay-bind"));
        assert!(!admission.serving(), "failed bind must not advertise serving");

        let relay = spawn_member_relay(occupied, true, admission.clone()).await.unwrap();
        let bound = relay.addr().expect("running relay must expose its bind address");
        assert_ne!(bound.port(), occupied.port());
        assert_ne!(bound.port(), 0);
        assert_eq!(bound.ip(), occupied.ip());
        assert!(admission.serving());
        // Confirm the returned actual address accepts TCP connections while original port remains held.
        let connection = tokio::net::TcpStream::connect(bound).await.unwrap();
        drop(connection);
        relay.shutdown().await;
        assert!(!admission.serving(), "shutdown must clear serving");
        drop(holder);
    }
}
