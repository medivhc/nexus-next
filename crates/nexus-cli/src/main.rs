use nexus_cli::daemon::{self, parse_tun_net, transport_config_with_public_fallback};
use nexus_cli::{load_agent, parse, run_client, ssh, ssh_args, ssh_fail, Cli, Cmd, RouteCmd, Sink, EXIT_INTERNAL, EXIT_USAGE};
use nexus_fabric_iroh::Relay;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use tokio::sync::mpsc;
use nexus_cli::UnixCtl;

mod anchor;
#[cfg(target_os = "linux")]
mod mount;
mod ssh_proxy;
mod web_serve;

/// 写到真实终端，每段都立即刷新，长时间运行的命令也能实时看到输出。
struct Terminal;

impl Sink for Terminal {
    fn out(&mut self, bytes: &[u8]) {
        let mut out = io::stdout().lock();
        let _ = out.write_all(bytes);
        let _ = out.flush();
    }
    fn err(&mut self, bytes: &[u8]) {
        let mut err = io::stderr().lock();
        let _ = err.write_all(bytes);
        let _ = err.flush();
    }
}

fn main() {
    let cli = match parse(std::env::args_os().skip(1), &mut Terminal) {
        Ok(cli) => cli,
        Err(code) => std::process::exit(code),
    };
    // 排查问题用：NEXUS_LOG=iroh=debug 之类的过滤规则，把内部日志写到标准错误。
    if let Ok(filter) = std::env::var("NEXUS_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(io::stderr)
            .try_init();
    }
    let data_dir = data_dir(&cli);
    // 终端会话的持有进程（M7.2）：自己建运行时，shell 退出才返回。
    if let Cmd::SessionHold { name, cols, rows, created_at_ms, restore } = &cli.cmd {
        let size = nexus_sys_real::Size { cols: *cols, rows: *rows };
        let r = nexus_sys_real::holder::run(&data_dir, name, size, nexus_core_proto::Timestamp(*created_at_ms), *restore);
        if let Err(e) = r {
            Terminal.err(format!("nexus session-hold: {e}\n").as_bytes());
            std::process::exit(EXIT_INTERNAL);
        }
        std::process::exit(0);
    }
    // 系统级保活安装（R146）：只动本机的服务定义，不需要运行时。
    if let Cmd::Daemon { action: Some(action), .. } = &cli.cmd {
        std::process::exit(nexus_cli::autostart::run(action, &data_dir, &mut Terminal));
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("无法启动运行时");
    let agent = match cli.agent.as_deref().map(load_agent).transpose() {
        Ok(a) => a,
        Err(msg) => {
            Terminal.err(format!("{}\n", serde_json::json!({ "error": "usage", "message": msg })).as_bytes());
            std::process::exit(EXIT_USAGE);
        }
    };
    let code = rt.block_on(async {
        match &cli.cmd {
            Cmd::Daemon {
                action: _,
                name, local_only, preflight, job_admission_budget, relay, relay_only, public_relay_fallback, egress_proxy, allow_virtual_direct, no_discovery, rendezvous, serve_relay, relay_bind, transit_udp, transit_udp_public, gateway,
                no_scheduling, agent_socket, proxy, tun, tun_net, host_group, mesh_v2: mesh_v2_args, anchor: anchor_args,
                #[cfg(target_os = "linux")]
                managed_services,
            } => {
                // 升级前检查新版本（M7.3）：读得了数据目录就行，不起网络。
                if *preflight {
                    return match nexus_cli::daemon::preflight(&data_dir) {
                        Ok(()) => 0,
                        Err(e) => {
                            Terminal.err(format!("nexus daemon --preflight: {e}\n").as_bytes());
                            EXIT_INTERNAL
                        }
                    };
                }
                let tun = match tun {
                    None => None,
                    Some(dev) => match parse_tun_net(tun_net) {
                        Some(pool) => Some((dev.clone(), pool)),
                        None => {
                            let msg = format!("--tun-net 应当是网段的起点加前缀（8 到 29），例如 198.18.0.0/16：{tun_net}");
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                    },
                };
                if let Some(label) = host_group.as_deref().filter(|l| !nexus_core_proto::host::valid_host_group(l)) {
                    let msg = format!("--host-group 不合法：1–32 个字符，只能用字母、数字、-、_ 和 .：{label}");
                    Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                    return nexus_cli::EXIT_INVALID_INPUT;
                }
                // 统一入口只对本机开放：别的机器连得上就等于把网络借给了它。
                let proxy = match proxy.as_deref().map(str::parse::<std::net::SocketAddr>) {
                    None => None,
                    Some(Ok(a)) if a.ip().is_loopback() => Some(a),
                    Some(_) => {
                        let msg = format!("--proxy 只能是本机地址，例如 127.0.0.1:1080：{}", proxy.as_deref().unwrap_or_default());
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        return nexus_cli::EXIT_INVALID_INPUT;
                    }
                };
                let proxy = match proxy {
                    None => None,
                    Some(a) => match tokio::net::TcpListener::bind(a).await {
                        Ok(l) => Some(l),
                        Err(e) => {
                            Terminal.err(format!("nexus daemon: 无法监听统一入口 {a}：{e}\n").as_bytes());
                            return EXIT_INTERNAL;
                        }
                    },
                };
                let agent_socket = agent_socket.clone().unwrap_or_else(|| data_dir.join("agent.sock"));
                let public_fallback = match daemon::resolve_public_relay_fallback(
                    public_relay_fallback.as_deref(),
                    std::env::var("NEXUS_PUBLIC_RELAY_FALLBACK").ok().as_deref(),
                ) {
                    Ok(v) => v,
                    Err(msg) => {
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        return nexus_cli::EXIT_INVALID_INPUT;
                    }
                };
                let mut config = match transport_config_with_public_fallback(*local_only, relay, *no_discovery, public_fallback, None) {
                    Ok(c) => c,
                    Err(msg) => {
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        return nexus_cli::EXIT_INVALID_INPUT;
                    }
                };
                if *relay_only {
                    config.direct = false;
                }
                config.allow_virtual_direct = *allow_virtual_direct;
                // R295：显式本机回环中继开发/测试开关（testkit 真机夹具经环境变量打开；默认严格过滤）。
                config.allow_loopback_relays = *local_only
                    || matches!(
                        std::env::var("NEXUS_ALLOW_LOOPBACK_RELAYS").ok().as_deref(),
                        Some("1") | Some("true") | Some("on")
                    );
                if let Some(spec) = egress_proxy.as_deref() {
                    match nexus_fabric_iroh::EgressProxy::parse(spec) {
                        Ok(parsed) => config.egress_proxy = parsed,
                        Err(e) => {
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": format!("--egress-proxy {e}") })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                    }
                }
                config.scheduling = !*no_scheduling;
                let mut extra_rendezvous = Vec::new();
                match daemon::parse_rendezvous(rendezvous) {
                    Ok(Some((main_rendezvous, extra))) => {
                        config.rendezvous = main_rendezvous;
                        extra_rendezvous = extra;
                    }
                    Ok(None) => {}
                    Err(msg) => {
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        return nexus_cli::EXIT_INVALID_INPUT;
                    }
                }
                // 成员中继（R129）、LAN Gateway（R135）。
                let serve_relay = if *serve_relay {
                    let relay_bind = relay_bind.as_deref().unwrap_or("0.0.0.0:3340");
                    match relay_bind.parse::<std::net::SocketAddr>() {
                        Ok(a) => Some(a),
                        Err(_) => {
                            let msg = format!("--relay-bind 应当是 地址:端口：{relay_bind}");
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                    }
                } else {
                    None
                };
                // 转接 UDP 数据面（R183）。
                let parse_addr = |flag: &str, v: &str| -> Result<std::net::SocketAddr, i32> {
                    v.parse::<std::net::SocketAddr>().map_err(|_| {
                        let msg = format!("{flag} 应当是 地址:端口：{v}");
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        nexus_cli::EXIT_INVALID_INPUT
                    })
                };
                // R188：默认开转接 UDP 数据面；off 关闭。
                let (transit_udp, transit_udp_fallback) = match transit_udp.as_deref().map(str::trim) {
                    None => (Some(daemon::DEFAULT_TRANSIT_UDP), true),
                    Some("off") => (None, false),
                    Some(v) => match parse_addr("--transit-udp", v) {
                        Ok(a) => (Some(a), false),
                        Err(code) => return code,
                    },
                };
                let mut udp_public = Vec::new();
                for v in transit_udp_public {
                    match parse_addr("--transit-udp-public", v) {
                        Ok(a) => udp_public.push(a),
                        Err(code) => return code,
                    }
                }
                // R413：opt-in Mesh v2 传输后端参数校验（默认 legacy 零改动）。
                let mesh_v2_backend = match nexus_cli::mesh_v2::resolve_transport_backend(
                    mesh_v2_args.transport_backend.as_deref(),
                    std::env::var("NEXUS_TRANSPORT_BACKEND").ok().as_deref(),
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                        return nexus_cli::EXIT_INVALID_INPUT;
                    }
                };
                let mesh_v2_listen = match mesh_v2_args.mesh_v2_listen.as_deref() {
                    None => None,
                    Some(v) => match parse_addr("--mesh-v2-listen", v) {
                        Ok(a) => Some(a),
                        Err(code) => return code,
                    },
                };
                let mesh_v2_proxy = match mesh_v2_args.mesh_v2_proxy.as_deref() {
                    None => None,
                    Some(v) => match parse_addr("--mesh-v2-proxy", v) {
                        Ok(a) if a.ip().is_loopback() => Some(a),
                        Ok(_) => {
                            let msg = format!("--mesh-v2-proxy 只能是本机回环地址，例如 127.0.0.1:1081：{v}");
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                        Err(code) => return code,
                    },
                };
                let mesh_v2_dns = match mesh_v2_args.mesh_v2_dns.as_deref() {
                    None => None,
                    Some(v) => match parse_addr("--mesh-v2-dns", v) {
                        Ok(a) if a.ip().is_loopback() => Some(a),
                        Ok(_) => {
                            let msg = format!("--mesh-v2-dns 只能是本机回环地址，例如 127.0.0.1:5354：{v}");
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                        Err(code) => return code,
                    },
                };
                let mut mesh_v2_peers = std::collections::BTreeMap::new();
                for spec in &mesh_v2_args.mesh_v2_peer {
                    match nexus_cli::mesh_v2::parse_peer_spec(spec) {
                        Ok((peer_name, addr)) => {
                            mesh_v2_peers.insert(peer_name, addr);
                        }
                        Err(msg) => {
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                    }
                }
                if mesh_v2_args.mesh_v2_min_epoch == 0 {
                    let msg = "--mesh-v2-min-epoch 必须 >= 1";
                    Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                    return nexus_cli::EXIT_INVALID_INPUT;
                }
                let mesh_v2_opts = nexus_cli::mesh_v2::MeshV2Options {
                    backend: mesh_v2_backend,
                    listen_udp: mesh_v2_listen,
                    proof_file: mesh_v2_args.mesh_v2_proof.clone(),
                    proxy_listen: mesh_v2_proxy,
                    dns_listen: mesh_v2_dns,
                    peers: mesh_v2_peers,
                    introducers: mesh_v2_args.mesh_v2_introducer.clone(),
                    tun_name: mesh_v2_args.mesh_v2_tun.clone(),
                    min_epoch: mesh_v2_args.mesh_v2_min_epoch,
                    ..Default::default()
                };
                let mesh = daemon::MeshOptions {
                    extra_rendezvous,
                    serve_relay,
                    serve_relay_fallback: relay_bind.is_none(),
                    gateway: *gateway,
                    transit_udp,
                    transit_udp_fallback,
                    transit_udp_public: udp_public,
                    mesh_v2: mesh_v2_opts,
                };
                // 锚点：先起中继和页面，本机也用自己的中继。
                let _anchor = if anchor_args.enabled() {
                    if let Err(e) = std::fs::create_dir_all(&data_dir) {
                        Terminal.err(format!("nexus daemon: 无法创建数据目录：{e}\n").as_bytes());
                        return EXIT_INTERNAL;
                    }
                    match anchor::start(anchor_args, &data_dir).await {
                        Err(anchor::BadArgs(msg)) => {
                            Terminal.err(format!("{}\n", serde_json::json!({ "error": "invalid_input", "message": msg })).as_bytes());
                            return nexus_cli::EXIT_INVALID_INPUT;
                        }
                        Ok(Err(e)) => {
                            Terminal.err(format!("nexus daemon: 锚点：{e}\n").as_bytes());
                            return EXIT_INTERNAL;
                        }
                        Ok(Ok(a)) => {
                            eprintln!("nexus daemon: 锚点 {}（页面和中继）", a.url);
                            if !*local_only {
                                // 锚点本机也用自己的中继：纯公共（只写 default）时换成锚点地址，
                                // 混写时把锚点地址作为自有候选并入池子。
                                config.relay = match std::mem::replace(&mut config.relay, Relay::Disabled) {
                                    Relay::Default => Relay::Custom(a.url.clone()),
                                    Relay::Custom(u) if u == a.url => Relay::Custom(u),
                                    Relay::Custom(u) => Relay::Pool(vec![a.url.clone(), u]),
                                    Relay::Pool(mut pool) => {
                                        if !pool.contains(&a.url) {
                                            pool.insert(0, a.url.clone());
                                        }
                                        Relay::Pool(pool)
                                    }
                                    other => other,
                                };
                            }
                            Some(a)
                        }
                    }
                } else {
                    if anchor_args.page_dir.is_some() {
                        let msg = "--page-dir 只用于锚点（--anchor 或 --anchor-dev）";
                        Terminal.err(format!("{}\n", serde_json::json!({ "error": "usage", "message": msg })).as_bytes());
                        return EXIT_USAGE;
                    }
                    None
                };
                let opts = daemon::Options {
                    data_dir: data_dir.clone(),
                    agent_socket,
                    name: name.clone(),
                    config,
                    proxy,
                    tun: tun.map(|(name, pool)| daemon::Tun::Named { name, pool }),
                    #[cfg(target_os = "linux")]
                    managed_services: managed_services.clone(),
                    // 测试在一台机器上跑几个节点，「外面」的服务就在本机网卡地址上。用环境变量而不是参数：
                    // 版本互通测试里的旧版本不认识新参数。
                    exit_to_own_addresses: std::env::var_os("NEXUS_EXIT_TO_OWN_ADDRESSES").is_some_and(|v| v == "1"),
                    mesh,
                    host: daemon::HostOptions {
                        host_group: host_group.clone(),
                        anchor_url: _anchor.as_ref().map(|a| a.url.clone()),
                        launch: nexus_cli::launch::params(&cli.cmd),
                    },
                    // 桌面/服务器默认（R281）：不注入移动端电源模式档位，传输层保持 1s/5s。
                    power_mode: None,
                };
                match daemon::run_with_job_admission_budget(opts, daemon::signalled(), *job_admission_budget).await {
                    Ok(()) => 0,
                    Err(e) => {
                        Terminal.err(format!("nexus daemon: {e}\n").as_bytes());
                        EXIT_INTERNAL
                    }
                }
            }
            // Unix 上在前面就处理了；别的系统没有持有进程。
            Cmd::SessionHold { .. } => EXIT_USAGE,
            Cmd::ProtocolVersion => {
                println!("{} {}", nexus_wire::WIRE_VERSION, nexus_wire::WIRE_MINOR);
                0
            }
            Cmd::SshProxy { host } => {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                ssh_proxy::run(ctl, host).await
            }
            Cmd::Web { cmd: nexus_cli::WebCmd::Serve { dir, listen } } => web_serve::run(&mut Terminal, dir, listen).await,
            Cmd::Ui { listen, dir } => run_ui(&data_dir, agent.is_some(), listen, dir.as_deref()).await,
            Cmd::Discovery { cmd: nexus_cli::enrollment::DiscoveryCmd::Serve { listen, mode } } => {
                nexus_cli::enrollment::run_discovery_serve(&mut Terminal, listen, mode).await
            }
            Cmd::Route { cmd: RouteCmd::Optimize { apply, json } } => {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                nexus_cli::route_optimize_cli::run_route_optimize(&ctl, *apply, *json, &mut Terminal).await
            }
            Cmd::Route { cmd: RouteCmd::Explain { target, deep: true, json, .. } } => {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                nexus_cli::deep_explain_cli::run_deep_explain_main(&data_dir, &ctl, target, *json, &mut Terminal).await
            }
            Cmd::ProxyEngine { cmd } => nexus_cli::run_proxy_engine(&data_dir, cmd, &mut Terminal).await,
            Cmd::Mesh { cmd } => nexus_cli::mesh_v2::run_mesh_cmd(&data_dir, agent.is_some(), cmd, &mut Terminal),
            Cmd::Policy { cmd: nexus_cli::PolicyCmd::Validate { file, json } } => {
                nexus_cli::policy_validate::run_file(file, *json, &mut Terminal)
            }
            Cmd::SshConfig { install } => {
                let exe = std::env::current_exe().unwrap_or_else(|_| "nexus".into());
                let dir = std::fs::canonicalize(&data_dir).unwrap_or(data_dir.clone());
                let block = nexus_cli::ssh_config_block(&exe, &dir);
                if !install {
                    print!("{block}");
                    0
                } else {
                    match nexus_cli::ssh_config_path() {
                        None => {
                            eprintln!("找不到 HOME/USERPROFILE，无法定位 ~/.ssh/config");
                            1
                        }
                        Some(path) => match nexus_cli::install_ssh_config_at(&path, &block) {
                            Ok((true, backup)) => {
                                println!("已写入 {}", path.display());
                                if let Some(b) = backup {
                                    println!("原文件已备份到 {}", b.display());
                                }
                                0
                            }
                            Ok((false, _)) => {
                                println!("{} 已包含 Nexus 配置，未改动", path.display());
                                0
                            }
                            Err(e) => {
                                eprintln!("写入 {} 失败：{e}", path.display());
                                1
                            }
                        },
                    }
                }
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Cmd::Drive { cmd: nexus_cli::drive::DriveCmd::Source { cmd } } => {
                nexus_cli::source_authority::run_owner(&data_dir, cmd, agent.is_some(), &mut Terminal).await
            }
            #[cfg(target_os = "linux")]
            Cmd::Drive { cmd: cmd @ nexus_cli::drive::DriveCmd::DeliverBound { .. } } => {
                nexus_cli::drive::run_bound_owner(&data_dir, cmd, agent.is_some(), &mut Terminal).await
            }
            #[cfg(target_os = "linux")]
            Cmd::Drive { cmd: nexus_cli::drive::DriveCmd::Mount { path, dir, record } } => {
                mount::run(path, dir, record.as_deref(), &data_dir, UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone()), &mut Terminal).await
            }
            // 恢复码的抄写校验（R144）：只在终端里、没有 --json、也没有显式跳过时交互；其他情况由 run_client 处理。
            cmd @ (Cmd::Init { skip_recovery_check: false, json: false, .. }
            | Cmd::RotateRoot { skip_recovery_check: false, json: false }
            | Cmd::Recover { from_shares: true, skip_recovery_check: false, json: false, .. })
                if io::stdin().is_terminal() && io::stdout().is_terminal() =>
            {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                let mut ask = |_: &str| {
                    let _ = io::stdout().flush();
                    let mut line = String::new();
                    match io::stdin().read_line(&mut line) {
                        Ok(0) | Err(_) => None,
                        Ok(_) => Some(line),
                    }
                };
                nexus_cli::run_recovery_interactive(cmd, &ctl, &mut Terminal, &mut ask).await
            }
            cmd @ Cmd::Ssh { .. } if io::stdin().is_terminal() && io::stdout().is_terminal() => {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                interactive_ssh(cmd, &ctl).await
            }
            cmd => {
                let ctl = UnixCtl::new(&data_dir, agent.clone()).with_reason(cli.reason.clone());
                run_client(cmd, &ctl, &mut tokio::io::stdin(), &mut Terminal).await
            }
        }
    });
    std::process::exit(code)
}

/// 在真实终端里运行 `nexus ssh`：原始模式，尺寸取自终端并跟随窗口变化。
async fn interactive_ssh(cmd: &Cmd, ctl: &UnixCtl) -> i32 {
    let mut args = match ssh_args(cmd) {
        Ok(a) => a,
        Err(msg) => {
            Terminal.err(format!("{}\n", serde_json::json!({ "error": "usage", "message": msg })).as_bytes());
            return EXIT_USAGE;
        }
    };
    let current = || crossterm::terminal::size().ok().map(|(cols, rows)| nexus_wire::Size { cols, rows });
    if !args.size_given {
        if let Some(size) = current() {
            args.size = size;
        }
    }
    let (tx, mut resizes) = mpsc::channel(4);
    if !args.size_given {
        #[cfg(unix)]
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut winch) = signal(SignalKind::window_change()) else { return };
            while winch.recv().await.is_some() {
                if let Some(size) = current() {
                    if tx.send(size).await.is_err() {
                        return;
                    }
                }
            }
        });
        // Windows 没有 SIGWINCH：每半秒看一次窗口大小，变了就告诉对方。
        #[cfg(windows)]
        tokio::spawn(async move {
            let mut last = current();
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let now = current();
                if now != last {
                    last = now;
                    if let Some(size) = now {
                        if tx.send(size).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
    if crossterm::terminal::enable_raw_mode().is_err() {
        Terminal.err("nexus ssh: 无法把终端切换到原始模式\n".as_bytes());
        return EXIT_INTERNAL;
    }
    let result = ssh(ctl, &args, &mut tokio::io::stdin(), &mut tokio::io::stdout(), &mut resizes).await;
    let _ = crossterm::terminal::disable_raw_mode();
    match result {
        Ok(code) => code,
        Err(e) => ssh_fail(&mut Terminal, &e),
    }
}

fn data_dir(cli: &Cli) -> PathBuf {
    if let Some(d) = &cli.data_dir {
        return d.clone();
    }
    if let Some(d) = std::env::var_os("NEXUS_DATA_DIR") {
        return d.into();
    }
    // Windows 上没有 HOME：用 %LOCALAPPDATA%\nexus（M11.3）。
    #[cfg(windows)]
    if let Some(d) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(d).join("nexus");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".local/share/nexus")
}

/// `nexus ui`（R158）：只连本人控制入口；以 agent 身份运行时拒绝（R16）。
async fn run_ui(data_dir: &std::path::Path, as_agent: bool, listen: &str, dir: Option<&std::path::Path>) -> i32 {
    use nexus_cli::ui_server::{find_assets, UiServer};
    let fail = |code: i32, kind: &str, message: &str| {
        Terminal.err(format!("{}\n", serde_json::json!({ "error": kind, "message": message })).as_bytes());
        code
    };
    if as_agent {
        return fail(nexus_cli::EXIT_DENIED, "denied", "agent 凭据不能打开管理界面：请以本人身份运行 nexus ui");
    }
    let Ok(addr) = listen.parse::<std::net::SocketAddr>() else {
        return fail(EXIT_USAGE, "usage", &format!("--listen 应当是 地址:端口，例如 127.0.0.1:0：{listen}"));
    };
    let assets = match find_assets(dir) {
        Ok(a) => a,
        Err(e) => return fail(nexus_cli::EXIT_INVALID_INPUT, "invalid_input", &e.0),
    };
    let server = match UiServer::bind(addr, assets, data_dir.to_path_buf()).await {
        Ok(s) => s,
        Err(e) => {
            let code = if addr.ip().is_loopback() { nexus_cli::EXIT_INTERNAL } else { nexus_cli::EXIT_INVALID_INPUT };
            return fail(code, "invalid_input", &e.0);
        }
    };
    let port = server.port();
    Terminal.out(
        format!(
            "Nexus 管理界面已在本机打开（只监听回环地址，按 Ctrl-C 结束）。\n\
             登录链接（只显示这一次，用过即失效，不要分享）：\n\n  {}\n\n\
             远程主机：在你的电脑上运行 ssh -L {port}:127.0.0.1:{port} <主机>，再在浏览器打开上面的链接。\n",
            server.login_url()
        )
        .as_bytes(),
    );
    tokio::select! {
        _ = server.run() => 0,
        _ = tokio::signal::ctrl_c() => 0,
    }
}
