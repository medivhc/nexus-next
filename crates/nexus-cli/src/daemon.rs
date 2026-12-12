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
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::ctl_endpoint::{self, BoxedCtlStream, CtlKind};
#[cfg(target_os = "linux")]
pub use crate::linux_management::ServiceBinding as ManagedServiceBinding;

/// 命令行参数对应的传输设置。`relay` 可以给多个：多于一个时是中继候选池（R127），iroh 选 home relay，
/// Nexus 在它故障时切换。
pub fn transport_config(local_only: bool, relay: &[String], no_discovery: bool) -> Config {
    if local_only {
        return Config::local_only();
    }
    let relay = match relay {
        [] => Relay::Default,
        [one] => match one.as_str() {
            "default" => Relay::Default,
            "disabled" => Relay::Disabled,
            url => Relay::Custom(url.to_string()),
        },
        many => Relay::Pool(many.iter().filter(|u| *u != "default" && *u != "disabled").cloned().collect()),
    };
    let rendezvous = (!no_discovery).then(|| nexus_fabric_iroh::rendezvous::DEFAULT_URL.to_string());
    Config { relay, discovery: !no_discovery, bind: None, direct: true, scheduling: true, rendezvous }
}

/// 非 TLS（`http://`）中继与碰头服务地址的显式授权（docs/design-relay-mesh.md：非 TLS Relay 仅允许
/// 通过 insecure 显式配置，不能静默降级）。返回启动时要打印到 stderr 的风险提示；不允许时返回错误说明。
pub fn check_plaintext_endpoints(
    relay: &[String],
    rendezvous: &[String],
    insecure_relay: bool,
) -> Result<Vec<String>, String> {
    let mut warnings = Vec::new();
    let endpoints = relay.iter().map(|u| ("中继", u)).chain(rendezvous.iter().map(|u| ("碰头服务", u)));
    for (kind, raw) in endpoints {
        let Ok(url) = url::Url::parse(raw) else { continue };
        if url.scheme() != "http" {
            continue;
        }
        let loopback = match url.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        if !loopback && !insecure_relay {
            return Err(format!(
                "{kind}地址 {raw} 是明文 http 且不在本机回环地址上：链路上的观察者能看到设备公钥、连接时间和流量规模等元数据。\
                 请改用 https；确实要用（测试网、内网）时显式加 --insecure-relay"
            ));
        }
        warnings.push(format!(
            "nexus daemon: 警告：{kind} {raw} 使用明文 http，链路上的观察者能看到设备公钥、连接时间和流量规模等元数据\
             （Nexus 业务流量仍端到端加密）{}",
            if loopback { "；仅限本机回环地址" } else { "；已由 --insecure-relay 显式允许" }
        ));
    }
    Ok(warnings)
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

/// `daemon` 的连通性韧性参数（R127–R135）。
#[derive(Clone, Debug, Default)]
pub struct MeshOptions {
    /// `--rendezvous` 给出的第二个及以后的碰头服务（第一个在 [`Config::rendezvous`]）。
    pub extra_rendezvous: Vec<String>,
    /// `--serve-relay`：在这个地址上提供只准入名册成员的中继（R129）。
    pub serve_relay: Option<std::net::SocketAddr>,
    /// `--gateway`：打开 LAN Gateway，在局域网里广播网关票据（R135）。
    pub gateway: bool,
    /// `--transit-udp`：转接 UDP 数据面的监听地址（R183）。
    pub transit_udp: Option<std::net::SocketAddr>,
    /// `--transit-udp-public`：转接 UDP 对外公布的地址；空时自动。
    pub transit_udp_public: Vec<std::net::SocketAddr>,
}

/// 运行常驻程序，直到节点停止或 `stop` 完成。
pub async fn run(opts: Options, stop: impl std::future::Future<Output = ()>) -> io::Result<()> {
    run_inner(opts, stop, None).await
}

/// Run with an application-owned platform adapter, such as Android's VpnService.
pub async fn run_with_managed_platform(
    opts: Options,
    stop: impl std::future::Future<Output = ()>,
    platform: ManagedPlatform,
) -> io::Result<()> {
    run_inner(opts, stop, Some(platform)).await
}

async fn run_inner(
    opts: Options,
    stop: impl std::future::Future<Output = ()>,
    platform: Option<ManagedPlatform>,
) -> io::Result<()> {
    let Options {
        data_dir, agent_socket, name, config, proxy, tun, exit_to_own_addresses, mesh, host,
        #[cfg(target_os = "linux")]
        managed_services,
    } = opts;
    let (data_dir, agent_socket) = (data_dir.as_path(), agent_socket.as_path());
    // 连接诊断日志（R174）：数据目录里的 diag.jsonl；桌面上同时写一行到标准错误（Android 的标准错误本来就是 daemon.log）。
    nexus_fabric::diag::init(data_dir.join(nexus_fabric::diag::FILE_NAME), !cfg!(target_os = "android"));
    nexus_fabric::diag::install_panic_hook();
    let diag_config = nexus_fabric::diag::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "wire": format!("{}.{}", nexus_wire::WIRE_VERSION, nexus_wire::WIRE_MINOR),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "relay": format!("{:?}", config.relay),
        "discovery": config.discovery,
        "direct": config.direct,
        "rendezvous": config.rendezvous.is_some(),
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
            let relay = nexus_fabric_iroh::pool::MemberRelay::spawn(bind, transport.admission()).await?;
            if let Some(addr) = relay.addr() {
                eprintln!("nexus daemon: 成员中继在 http://{addr}（只准入名册成员；用 nexus relay add --served-by 加入候选池）");
                member_relay_addr = Some(addr.to_string());
            }
            Some(relay)
        }
    };
    if let Some(bind) = mesh.transit_udp {
        let local = transport.serve_transit_udp(bind, mesh.transit_udp_public.clone()).await?;
        eprintln!("nexus daemon: 转接 UDP 数据面在 {local}（还要 nexus transit enable 和管理策略授权本机承担转接）");
    }
    let mut diag_config = diag_config;
    diag_config["node"] = nexus_fabric::diag::json!(nexus_fabric::Transport::node_id(&transport).short());
    diag_config["name"] = nexus_fabric::diag::json!(name);
    nexus_fabric::diag::emit("daemon.start", diag_config);
    let node = Node::new(transport, system, &name)?;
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
    if let Some(platform) = platform {
        node.set_managed_platform(platform);
        node.reconcile_managed_capture_startup()
            .map_err(|error| io::Error::other(error.message))?;
    }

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

    if let Some(listener) = proxy {
        let entry = node.proxy_entry();
        if let Ok(a) = listener.local_addr() {
            eprintln!("nexus daemon: 统一入口 {a}（SOCKS5 / HTTP 代理）");
            node.add_listener("unified_entry", &a.to_string(), &["socks5", "http"]);
        }
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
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
    tokio::spawn(confirm_upgrade(data_dir.to_path_buf(), tx.clone(), reexec_tx.clone()));
    let owner_dir = data_dir.to_path_buf();
    let owner_reexec = reexec_tx.clone();
    let owner_tx = tx.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok(stream) => {
                    tokio::spawn(serve_ctl(stream, owner_tx.clone(), false, Some(owner_dir.clone()), Some(owner_reexec.clone())));
                }
                Err(e) => {
                    eprintln!("nexus daemon: 控制入口 accept 出错：{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
    if let Some(mut agent_listener) = agent_listener {
        let agent_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                match agent_listener.accept().await {
                    Ok(stream) => {
                        tokio::spawn(serve_ctl(stream, agent_tx.clone(), true, None, None));
                    }
                    Err(e) => {
                        eprintln!("nexus daemon: agent 入口 accept 出错：{e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }

    // LAN Gateway 的局域网广播（R135）：只在网关打开时广播（daemon --gateway 或 nexus gateway on）。
    {
        let beacon_tx = ask_tx.clone();
        let beacon_name = name.clone();
        tokio::spawn(async move {
            let mut sock = None;
            loop {
                tokio::time::sleep(crate::gateway_beacon::EVERY_BEACON).await;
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
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate() => {}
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
    let Ok(hello) = read_msg::<_, CtlHello>(&mut stream).await else { return };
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
    tokio::join!(forward_inputs, forward_responses);
}

#[cfg(test)]
mod tests {
    use super::check_plaintext_endpoints;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // 回环地址上的 http 中继/碰头服务（本机开发、测试）允许，但要提示明文风险。
    #[test]
    fn loopback_http_relay_is_allowed_with_a_warning() {
        // covers: R127, R128, R130
        for url in ["http://127.0.0.1:3340", "http://127.8.0.1/", "http://localhost:3340", "http://[::1]:3340"] {
            let warnings = check_plaintext_endpoints(&v(&[url]), &[], false)
                .unwrap_or_else(|e| panic!("{url} 应被允许：{e}"));
            assert_eq!(warnings.len(), 1, "{url} 应打印一条风险提示：{warnings:?}");
            assert!(warnings[0].contains(url) && warnings[0].contains("明文"), "{warnings:?}");
        }
        let warnings = check_plaintext_endpoints(&[], &v(&["http://127.0.0.1:8080/pkarr"]), false).unwrap();
        assert_eq!(warnings.len(), 1);
    }

    // 非回环 http 地址没有 --insecure-relay 时拒绝启动，并说清楚原因和开关名。
    #[test]
    fn non_loopback_http_without_flag_is_rejected() {
        // covers: R127, R128, R130
        let err = check_plaintext_endpoints(&v(&["http://203.0.113.5:3340"]), &[], false).unwrap_err();
        assert!(err.contains("http://203.0.113.5:3340") && err.contains("--insecure-relay"), "{err}");
        let err = check_plaintext_endpoints(&v(&["default"]), &v(&["http://relay.example.com/pkarr"]), false)
            .unwrap_err();
        assert!(err.contains("http://relay.example.com/pkarr") && err.contains("--insecure-relay"), "{err}");
        // 中继池里只要有一个是非回环 http 也拒绝。
        assert!(check_plaintext_endpoints(&v(&["https://a.example.com", "http://10.0.0.2:3340"]), &[], false).is_err());
        // 形似回环的域名不算回环。
        assert!(check_plaintext_endpoints(&v(&["http://localhost.example.com"]), &[], false).is_err());
        assert!(check_plaintext_endpoints(&v(&["HTTP://203.0.113.5"]), &[], false).is_err());
    }

    // 带 --insecure-relay 时允许非回环 http，但每个地址都打印风险警告。
    #[test]
    fn non_loopback_http_with_flag_is_allowed_with_warning() {
        // covers: R127, R128, R130
        let warnings = check_plaintext_endpoints(
            &v(&["http://203.0.113.5:3340"]),
            &v(&["http://198.51.100.7/pkarr"]),
            true,
        )
        .unwrap();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().all(|w| w.contains("明文") && w.contains("元数据")), "{warnings:?}");
    }

    // https、default、disabled 不受影响，也不打印提示。
    #[test]
    fn https_and_keywords_are_unaffected() {
        // covers: R127, R128, R130
        let warnings = check_plaintext_endpoints(
            &v(&["default", "disabled", "https://relay.example.com", "https://203.0.113.5:443"]),
            &v(&["default", "disabled", "https://anchor.example.com/pkarr"]),
            false,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}
