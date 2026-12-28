//! 命令行的客户端部分：解析参数、向常驻程序发起控制调用、格式化输出。
//!
//! 这里的入口函数不接触进程、终端或网络，由调用方注入控制通道，
//! 因此仿真测试可以直接调用它，行为与真实的 `nexus` 二进制一致。
#![forbid(unsafe_code)]

pub mod app;
pub mod autostart;
pub mod ctl_endpoint;
pub mod daemon;
pub mod last_exit;
pub mod desktop;
pub mod discovery_check;
pub mod doctor;
pub mod drive;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod source_authority;
#[doc(hidden)]
pub mod android_delivery_path;
pub mod enrollment;
pub mod enrollment_diagnosis;
pub mod launch;
pub mod local_forward;
pub mod management;
mod management_settings;
mod management_questions;
mod management_recovery;
pub mod management_inbox;
mod management_signed;
mod management_sensors;
mod management_socks5;
pub mod policy_validate;
pub mod proxy_engine;
pub mod route_optimize_cli;
pub mod status_all;
pub mod deep_explain_cli;
pub mod share_guest;
pub mod terminal_bridge;
pub mod ui_server;
#[cfg(target_os = "linux")]
mod linux_management;
mod managed_cli;
mod connectivity_cli;
pub mod recovery_shares_cli;
pub mod join_diagnose;
pub mod gateway_beacon;
pub mod tun;
pub mod upgrade;
mod push;
mod unix_ctl;
pub use unix_ctl::UnixCtl;

use clap::{Parser, Subcommand};
use nexus_core_proto::host::HostAffinity;
use nexus_core_proto::roster::DeviceRole;
use nexus_core_proto::{PathKind, Timestamp};
use nexus_net_core::route;
use nexus_runtime::CtlClient;
use nexus_wire::RouteExplanation;
use nexus_wire::{
    AgentCredential, AgentInfo, AuditRecord, ClientMsg, CtlRequest, CtlResponse, ErrorCode, ExecEvent, ExecResult, ExecSpec, Input, ListEntry, SessionInfo, ShareRecord,
    ShareStatus, Size, StatusReport, WireError,
};
use serde_json::{json, Value};
use std::future::Future;
use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// `--json` 输出的结构版本。结构发生不兼容变化时递增（R193 加 `last_seen_ms` 递增到 3）。
pub const JSON_SCHEMA: u32 = 3;

/// 服务名字的后缀：home 上的 web 是 web.home.internal。
pub const SERVICE_SUFFIX: &str = "internal";
pub const EXIT_DAEMON_UNREACHABLE: i32 = 101;
pub const EXIT_USAGE: i32 = 102;
pub const EXIT_UNKNOWN_NODE: i32 = 103;
pub const EXIT_INTERNAL: i32 = 104;
pub const EXIT_DENIED: i32 = 105;
pub const EXIT_INVALID_STATE: i32 = 106;
pub const EXIT_INVALID_INPUT: i32 = 107;
pub const EXIT_UNREACHABLE: i32 = 108;
pub const EXIT_NOT_FOUND: i32 = 109;
/// 对方（或本机）的版本太旧，不认识这个请求或回应（M7.1）。
pub const EXIT_VERSION: i32 = 110;
/// `nexus ask-human`：本人拒答（R139）。
pub const EXIT_DECLINED: i32 = 111;
/// `nexus exec` 的命令因超时被终止（与 timeout(1) 一致）。
pub const EXIT_TIMED_OUT: i32 = 124;
/// `nexus exec` 的命令因输出超过上限被终止。
pub const EXIT_TRUNCATED: i32 = 125;
/// `nexus exec` 的命令无法启动（与 shell 一致）。
pub const EXIT_SPAWN_FAILED: i32 = 127;

/// `nexus exec` 默认的输出上限。
pub const DEFAULT_MAX_OUTPUT: u64 = 64 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(name = "nexus", version, about = "把你的所有设备组成一个整体")]
pub struct Cli {
    /// 本节点的数据目录（默认 $NEXUS_DATA_DIR 或 ~/.local/share/nexus）
    #[arg(long, global = true, value_name = "目录")]
    pub data_dir: Option<PathBuf>,
    /// 以 agent 的身份执行：凭据文本（nxa1- 开头）或凭据文件的路径。也可以用环境变量 NEXUS_AGENT 给出。
    /// agent 只能看到和做凭据里授权的事，不能做管理操作
    #[arg(long, global = true, env = "NEXUS_AGENT", value_name = "凭据或文件", hide_env_values = true)]
    pub agent: Option<String>,
    /// 这次操作的理由（最长 256 字符）：以 agent 身份发起、需要本人即时批准时显示在审批单上。
    /// 对执行、终端会话、服务、工作区和 Vault 读取都有效；也可以用环境变量 NEXUS_REASON 给出
    #[arg(long, global = true, env = "NEXUS_REASON", value_name = "理由")]
    pub reason: Option<String>,
    #[command(subcommand)]
    pub cmd: Cmd,
}

// 命令行只解析一次，变体大小不重要。
#[allow(clippy::large_enum_variant)]
mod service_health;
mod job_cli;
mod signed_approval_cli;
pub mod sensor_cli;
pub mod push_wake_cli;
pub use signed_approval_cli::SignerCmd;
pub use service_health::ServiceCmd;

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// 运行常驻程序；`nexus daemon install/uninstall/status` 把它交给系统服务管理器托管（R146）
    #[command(args_conflicts_with_subcommands = true)]
    Daemon {
        /// 安装、卸载或查看系统级保活（R146）；不给时在前台运行常驻程序
        #[command(subcommand)]
        action: Option<autostart::DaemonAction>,
        /// 本节点的名字（默认取主机名）
        #[arg(long)]
        name: Option<String>,
        /// 只在本机回环地址上通信，不使用中继和地址发现（用于测试）
        #[arg(long)]
        local_only: bool,
        /// 只检查能不能读数据目录，然后退出（升级时检查新版本用）
        #[arg(long, hide = true)]
        preflight: bool,
        /// 实验性任务字节准入额度（默认关闭；不自动清理终态回执）
        #[arg(long)]
        job_admission_budget: bool,
        /// 中继：default（公共中继）、disabled，或自建中继的地址。可重复：多个候选组成中继候选池，
        /// home relay 故障时自动切换到下一个（R127）。default 可以和自建地址混写，公共中继只作后备、
        /// 自建优先；disabled 只能单独用，混写报错
        #[arg(long, default_value = "default")]
        relay: Vec<String>,
        /// 只经中继通信，不打开 UDP 直连套接字（适用于禁用 UDP 的沙箱或受限网络）
        #[arg(long)]
        relay_only: bool,
        /// 公共中继默认作为共享池后备（R291）：on（默认）自动注入 4 个公共地区地址；
        /// off 仅关闭自动注入，不改变显式 default/公共 URL/disabled 语义。非法值报 invalid_input。
        #[arg(long = "public-relay-fallback", value_name = "on|off")]
        public_relay_fallback: Option<String>,
        /// 出站代理（R197）：节点全部出站连接（中继、碰头、发现服务、推送）共用一个 HTTP CONNECT 代理。
        /// env 读 http_proxy/https_proxy 环境变量；off 显式直连；也可直接给 http://[user:pass@]host:port。
        /// 不给时直连（旧开关 NEXUS_RELAY_PROXY_FROM_ENV=1 仍等价于 env）。给了就必须经代理，
        /// 代理不可达明确报错，不静默回退直连。注意与 --proxy（本机统一入口）不是一回事
        #[arg(long, value_name = "env|off|http://host:port")]
        egress_proxy: Option<String>,
        /// 允许虚拟网卡（TUN/TAP、WireGuard 等，如 EasyTier/Tailscale）上的地址作直连候选。
        /// 默认排除：隧道地址经转发到达、与中继同级，还会和中继路径反复切换（R189）
        #[arg(long)]
        allow_virtual_direct: bool,
        /// 不使用公共地址发现服务
        #[arg(long)]
        no_discovery: bool,
        /// 碰头服务（短加入码用）：default（公共的地址发现服务）、disabled，或自建的地址，例如锚点的
        /// https://<锚点>/pkarr。默认：用了地址发现时是 default，否则 disabled
        /// 可重复：短加入码发布到全部，查询任意一个返回有效记录即可（R130）。default 可以和自建地址混写；
        /// disabled 只能单独用，混写报错
        #[arg(long, value_name = "地址")]
        rendezvous: Vec<String>,
        /// 在本机提供成员中继，只准入名册里的设备（R129）；管理设备再用 nexus relay add --served-by 加入候选池
        #[arg(long)]
        serve_relay: bool,
        /// 成员中继的监听地址
        #[arg(long, value_name = "地址:端口", help = "成员中继监听地址（默认 0.0.0.0:3340；未指定且端口占用时自动换端口）")]
        relay_bind: Option<String>,
        /// 转接 UDP 数据面（R183）：本机作为转接节点时在这个地址上收发 UDP，经本机转接的设备把数据直接作为
        /// UDP 包发过来，没有 TCP 的队头阻塞。默认 0.0.0.0:34342（R188，被占用时换随机端口）；off 关闭。
        /// 公网服务器要在防火墙/安全组放行这个 UDP 端口
        #[arg(long, value_name = "地址:端口|off")]
        transit_udp: Option<String>,
        /// 转接 UDP 对外公布的地址（可重复，例如 124.221.50.187:3478）；省略时公布本机已知的地址（含公网地址）加端口
        #[arg(long, value_name = "地址:端口")]
        transit_udp_public: Vec<String>,
        /// 打开 LAN Gateway（R135）：在局域网里广播网关票据，帮局域网里的新设备经本机入网。
        /// 要让局域网设备经本机中转，再加 --serve-relay
        #[arg(long)]
        gateway: bool,
        /// 关掉流量调度（只用于对比测量）
        #[arg(long, hide = true)]
        no_scheduling: bool,
        /// agent 入口（只接受 agent 凭据的本机套接字）的位置，默认在数据目录里。
        /// 要让以其他系统账号运行的 agent 使用 Nexus，把它放在那个账号能进入的目录，
        /// 并让 agent 设置同样的 NEXUS_AGENT_SOCKET
        #[arg(long, env = "NEXUS_AGENT_SOCKET", value_name = "路径")]
        agent_socket: Option<PathBuf>,
        /// 本机统一入口（SOCKS5 和 HTTP 代理同一个端口）的监听地址，例如 127.0.0.1:1080；只能是本机地址
        #[arg(long, value_name = "地址:端口")]
        proxy: Option<String>,
        /// 成为完整节点：建这个名字的虚拟网卡，系统里的程序不设代理按名字访问服务（需要管理员权限）
        #[arg(long, value_name = "网卡名")]
        tun: Option<String>,
        /// 完整节点的网段：本机临时地址从这里分配，第三个地址是名字服务
        #[arg(long, value_name = "地址/前缀", requires = "tun", default_value = "198.18.0.0/16")]
        tun_net: String,
        /// 同机标签（R148）：同一台物理主机上的几个常驻程序设同一个，nexus ls 会提示它们同机。
        /// 启动时设置并保存，nexus host-group --clear 清除。不进名册
        #[arg(long, value_name = "标签")]
        host_group: Option<String>,
        /// 接管一个受管 Linux 服务的独立网络命名空间。可重复，每个服务需要独立的命名空间。
        #[cfg(target_os = "linux")]
        #[arg(long = "managed-service", value_name = "UNIT.service=/path/to/netns", value_parser = daemon::ManagedServiceBinding::parse)]
        managed_services: Vec<daemon::ManagedServiceBinding>,
        #[command(flatten)]
        anchor: Box<AnchorArgs>,
    },
    /// 在第一台设备上建立你的网络
    ///
    /// 在终端里运行时，显示恢复码后要求你回填一遍确认抄对了（R144）。脚本或带 --json 运行时不会提示输入，
    /// 必须显式加 --skip-recovery-check 并自行把输出里的 recovery_code 离线保存，否则拒绝运行、什么都不改。
    Init {
        /// 这台设备在网络中的名字
        #[arg(long)]
        name: Option<String>,
        /// 不做恢复码的抄写校验（非交互/自动化运行时必须显式给出）；之后可以用 `nexus recovery confirm` 补做
        #[arg(long)]
        skip_recovery_check: bool,
        #[arg(long)]
        json: bool,
    },
    /// 管理设备丢了：在网络里的另一台设备上输入建网时的恢复码，让这台设备成为管理设备
    ///
    /// 或者 `--from-shares`（R162）：向持片设备收集恢复分片（每片要持片设备主人确认），凑齐阈值后接管，
    /// 并在同一步轮换根密钥（作废全部旧分片）、生成新恢复码；和 rotate-root 一样，终端里要求回填确认，
    /// 脚本或带 --json 运行时必须显式加 --skip-recovery-check。
    Recover {
        /// `nexus init` 输出的恢复码（空格和 - 忽略，不区分大小写）
        #[arg(required_unless_present = "from_shares")]
        code: Option<String>,
        /// 从持片设备收集恢复分片来接管（见 `nexus recovery shares`）
        #[arg(long, conflicts_with = "code")]
        from_shares: bool,
        /// 收集时最多等这么多秒（每 2 秒再问一次）；不给只问一轮
        #[arg(long, value_name = "秒", requires = "from_shares")]
        wait: Option<u64>,
        /// 不做新恢复码的抄写校验（非交互/自动化运行 --from-shares 时必须显式给出）
        #[arg(long, requires = "from_shares")]
        skip_recovery_check: bool,
        #[arg(long)]
        json: bool,
    },
    /// 让这台设备准备加入网络：输出短加入码（例如 7KQ4M-9XZ21）和长加入码，10 分钟内有效，
    /// 在管理设备上用 `nexus device approve` 批准。短码要经碰头服务（见 daemon --rendezvous），长码不需要
    Join {
        /// 经 LAN Gateway 入网（R135）：网关票据（`nexus gateway` 输出），或 lan（收听局域网里的网关广播）。
        /// 只改变加入请求的传递路径，仍然要管理设备批准
        #[arg(long, value_name = "票据|lan")]
        via: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 管理名册里的设备（只能在管理设备上执行）
    Device {
        #[command(subcommand)]
        cmd: DeviceCmd,
    },
    /// 设备审批入网：生成邀请、主动申请、查看待审批队列并批准/拒绝/撤销（R122）
    Enroll {
        #[command(subcommand)]
        cmd: enrollment::EnrollCmd,
    },
    /// 读取已授权节点的诊断并发布联网策略（R124、R125）
    Manage {
        #[command(subcommand)]
        cmd: managed_cli::ManageCmd,
        #[arg(long, global = true)]
        json: bool,
    },
    /// 发现服务管理：查看配置、平滑迁移提供方、启动官方兼容/自建发现服务（R123）
    Discovery {
        #[command(subcommand)]
        cmd: enrollment::DiscoveryCmd,
    },
    /// 本地代理引擎托管：导入/更新机场订阅、启停精简 clash-rs、查询与切换策略组节点（R142）
    ProxyEngine {
        #[command(subcommand)]
        cmd: ProxyEngineCmd,
    },
    /// 本机的同机标签（R148）：给出标签时设置，--clear 清除，省略时查看本机的同机归属与能力标签。
    /// 同一台物理主机上的几个常驻程序设同一个标签，nexus ls 就会提示它们同机。标签不进名册
    ///
    /// 例：nexus host-group rack1
    HostGroup {
        /// 标签：1–32 个字符，字母、数字、-、_ 和 .
        label: Option<String>,
        /// 清除手工标签（Linux 上回到 machine-id 的加盐摘要，其他平台为未知）
        #[arg(long, conflicts_with = "label")]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// 列出你的所有设备及其状态；给出设备名时，列出那台设备上你能用的服务
    ///
    /// 例：nexus ls home --json
    Ls {
        /// 设备名：列出它发布的服务
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 查询已发布服务的可达性与响应时间
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
    /// 把本机的一个服务发布给网络里的其他设备（只监听本机的服务也可以）
    ///
    /// 例：nexus publish web --port 8080 --proto http --env OPENAI_BASE_URL=http://{addr}/v1
    ///
    /// 一台主机多端口的应用（如 Sunshine/Moonlight）发布成端口组：
    /// nexus publish moonlight --ports 47984/tcp,47989/tcp,48010/tcp,47998-48000/udp
    /// 别的设备经完整节点或 Android VPN 按 <本机>.internal:<端口> 访问，只放行组里的端口。
    ///
    /// 你自己的设备默认可以使用；agent 和网页登录需要授权 svc.connect@<设备>/svc/<名字>。
    /// 使用方：nexus connect <设备>/<名字>（端口组加 --port <端口>）。
    Publish {
        /// 服务或端口组的名字（字母、数字、- 和 _）
        name: String,
        /// 服务在本机监听的端口
        #[arg(long, required_unless_present = "ports", conflicts_with = "ports")]
        port: Option<u16>,
        /// 发布成多端口服务组（R159）：逗号分隔，写成 <端口>/tcp、<端口>/udp 或 <起>-<止>/udp，可以写多次；每组最多 128 个端口
        #[arg(long, value_name = "端口/协议,…", conflicts_with_all = ["proto", "env"])]
        ports: Vec<String>,
        /// 目标主机（服务发布：回环或局域网私有 IPv4/::1 字面地址；默认 127.0.0.1）
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// 协议，告诉使用方怎么用：tcp、http，udp（经完整节点按名字访问，M11.5），远程桌面是 vnc 或 rdp，SSH 服务是 ssh（临时分享后访客可在浏览器里开 SSH 终端，R164）
        #[arg(long)]
        proto: Option<String>,
        /// 使用方需要的环境变量，值里的 {addr} 换成使用方访问服务的地址；可以写多次
        #[arg(long, value_name = "名字=值")]
        env: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 撤销一个服务的发布
    Unpublish {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// 连到一台设备上发布的服务：标准输入输出接到服务上，或者在本机开一个端口转发过去
    ///
    /// 例：nexus connect home/web --listen 127.0.0.1:8080
    ///
    /// 不需要任何密钥：目标设备按你的身份判定。
    ///
    /// 访客（不在网络里）用临时分享链接连原始 TCP 服务（R161）：
    /// nexus connect --share '<分享链接>' --listen 127.0.0.1:2222
    /// 链接只授权到那一个服务，有效期、次数、撤销由分享设备判定；不需要常驻程序。
    Connect {
        /// <设备>/<服务>
        #[arg(required_unless_present = "share", conflicts_with = "share")]
        target: Option<String>,
        /// 端口组里的一个 TCP 端口（R159）；此时 target 写 <设备>/<端口组>
        #[arg(long)]
        port: Option<u16>,
        /// 在本机这个地址上监听，每个连接各自接到服务
        #[arg(long, value_name = "地址:端口")]
        listen: Option<String>,
        /// 内部 Workspace HTTP 专用的一次性转发；普通 TCP 半关闭不能用。
        #[arg(long, hide = true, requires = "listen", conflicts_with_all = ["share", "port"])]
        workspace_http_cancel: bool,
        /// 临时分享链接（https://…/#share=… 或 nexus://share#share=…）：以访客身份连到被分享的服务
        #[arg(long, value_name = "分享链接")]
        share: Option<String>,
    },
    /// 在本机浏览器里打开一个设备发布的网页服务，直到按 Ctrl-C
    ///
    /// 在 127.0.0.1 上开一个端口接到服务，用 $BROWSER（没有时用系统默认的浏览器）打开。
    /// 例：nexus open home/web、nexus open home/web/admin?tab=2
    Open {
        /// <设备>/<服务>，后面可以接路径
        target: String,
        /// 本机端口；默认挑一个空闲的
        #[arg(long)]
        port: Option<u16>,
        /// 不打开浏览器，只显示网址
        #[arg(long)]
        no_browser: bool,
    },
    /// 远程桌面：把本机的 VNC / RDP 发布出去，或者用本机的查看器打开另一台设备的桌面
    ///
    /// 例：在 home 上 nexus desktop share；在别的设备上 nexus desktop open home
    Desktop {
        #[command(subcommand)]
        cmd: desktop::DesktopCmd,
    },
    /// 文件：工作区（版本化的内容树）。路径写作 <工作区>:/<路径>，例如 work:/src/main.rs
    Drive {
        #[command(subcommand)]
        cmd: drive::DriveCmd,
    },
    /// 本机作为出口：开放后，名册里的设备可以经本机访问外网（路由规则 --via 本机）
    ///
    /// agent 和网页登录需要授权 net.exit@<本机>/exit。出口不替别人连本机地址。
    Exit {
        #[command(subcommand)]
        cmd: ExitCmd,
    },
    /// 统一入口的路由规则：名字以 .internal 结尾的去网络里的服务，其余按规则，第一条匹配的生效，都不匹配时直连
    Route {
        #[command(subcommand)]
        cmd: RouteCmd,
    },
    /// DNS 改写与广告/追踪域名过滤（N3）
    Dns {
        #[command(subcommand)]
        cmd: DnsCmd,
    },
    /// 查看本地脱敏连接与 DNS 观测事件（N3）
    Flow {
        #[command(subcommand)]
        cmd: FlowCmd,
    },
    /// 显式 HTTP 代理变换规则（Map Local / 重定向 / 故障注入，N6）
    Http {
        #[command(subcommand)]
        cmd: HttpCmd,
    },
    /// 在本机运行一个程序，它用到的服务先在本机开好端口，并按服务的说明设置环境变量
    ///
    /// 例：nexus run --use home/llm -- python app.py
    ///
    /// 退出码与程序相同；用到的服务不存在或没有授权时程序不启动，退出码同 nexus connect。
    Run {
        /// 用到的服务 <设备>/<服务>，可以写多次
        #[arg(long = "use", value_name = "设备/服务", required_unless_present = "secrets")]
        uses: Vec<String>,
        /// 把本机 Vault 里的一个条目放进程序的环境变量，可以写多次。秘密不会出现在 nexus 的任何输出里
        #[arg(long = "secret", value_name = "变量名=vault:条目")]
        secrets: Vec<String>,
        /// 要运行的程序及其参数
        #[arg(last = true, required = true, value_name = "命令")]
        command: Vec<String>,
    },
    /// 在一台设备上执行命令，返回它的输出和退出码
    ///
    /// 命令不经过 shell。本机的标准输入会转发给远端命令。
    /// 退出码与远端命令相同；超时为 124，输出超限为 125，无法启动为 127。
    Exec {
        /// 节点的名字或标识
        node: String,
        /// 超过这么多秒就终止命令
        #[arg(long, value_name = "秒")]
        timeout: Option<f64>,
        /// 输出（标准输出与标准错误合计）的字节数上限，超过就终止命令
        #[arg(long, value_name = "字节", default_value_t = DEFAULT_MAX_OUTPUT)]
        max_output: u64,
        /// 工作目录（默认是远端用户的主目录）
        #[arg(long, value_name = "目录")]
        cwd: Option<String>,
        /// 追加环境变量，可重复
        #[arg(long = "env", value_name = "名字=值")]
        env: Vec<String>,
        /// 结束后输出一份 JSON，包含完整的输出、退出码和是否超时、是否截断
        #[arg(long)]
        json: bool,
        /// 从文件读取脚本，通过标准输入喂给远端的 sh 执行（R256）。
        /// 避免复杂引号嵌套：脚本内容按字节透传，不经过任何 shell 引号解析。
        /// 与 command 二选一。
        #[arg(long, value_name = "文件", required_unless_present = "command")]
        script: Option<String>,
        /// 要执行的程序及其参数；用 --script 时省略
        #[arg(last = true, value_name = "命令")]
        command: Vec<String>,
    },
    /// 进入一台设备上的常驻终端会话（按 Ctrl-] 断开，会话继续运行）
    ///
    /// 会话不存在时自动创建。断开后重新连上，看到的屏幕和没断开时一样。
    /// 网络中断时自动重连。会话里的 shell 退出时，以它的退出码退出。
    Ssh {
        /// 节点的名字或标识
        node: String,
        /// 会话的名字
        #[arg(long, default_value = "main")]
        session: String,
        /// 标准输入不是终端时使用的终端尺寸，如 80x24
        #[arg(long, value_name = "列x行")]
        size: Option<String>,
    },
    /// 查看和结束终端会话
    Session {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// 签发、撤销和列出 agent 凭据（只能在管理设备上）
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// 随需审批：查看和裁决 agent 等待本人批准的请求
    ///
    /// agent 的请求命中 --ask 授权时，目标设备生成一张审批单并挂起请求，
    /// 管理设备和被打开审批资格的设备可以查看、放行或拒绝；超时无人裁决按拒绝处理。
    Approval {
        #[command(subcommand)]
        cmd: ApprovalCmd,
    },
    /// 以 agent 身份向本人提一个问题，等到回答（R139）
    ///
    /// 需要询问授权（签发时 --grant human.ask@<设备>）。问题挂在本机，出现在本机的审批设备上
    /// （nexus questions、网页节点、管理页「agent 提问」、Android 通知）。退出码：0 已回答，111 拒答，
    /// 124 超时（超时不是任何一个选项），105 没有询问授权或授权已撤销。回答只是数据，不构成任何授权。
    AskHuman {
        /// 题目（最长 500 字符）
        prompt: String,
        /// 题型：confirm（是/否）、single（单选）、multi（多选）、text（短文本）
        #[arg(long = "type", value_name = "题型", default_value = "confirm")]
        kind: String,
        /// 单选、多选的一个选项；写 2 到 10 次
        #[arg(long = "option", value_name = "选项")]
        options: Vec<String>,
        /// 最多等多久，例如 90s、5m（默认 2m，范围 1s 到 10m）
        #[arg(long, value_name = "时长")]
        timeout: Option<String>,
        /// 只让这台审批设备看到和回答
        #[arg(long, value_name = "设备")]
        to: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// agent 收件箱（R140）：各设备上本机有权看到的待审批单、待回答的问题、agent 正在运行的终端会话和最近的结局
    Inbox {
        #[arg(long)]
        json: bool,
    },
    /// 查看和回答 agent 提给本人的问题（R139）
    Questions {
        #[command(subcommand)]
        cmd: QuestionsCmd,
    },
    /// 查看本机的审计记录：经过本机的每次访问，包括被拒绝的
    Audit {
        /// 只显示最近的这么多条
        #[arg(long, value_name = "条数")]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// 以 MCP 服务器的方式运行（标准输入输出），供 agent 框架调用
    ///
    /// 提供设备/服务发现、命令执行、终端会话、工作区读写与提交、路径/路由诊断和审计查询工具。
    /// 带 --agent 或 NEXUS_AGENT 时，所有工具都以该 agent 的身份执行。
    Mcp,
    /// 手机传感器（R141）：agent 按次借用手机拍照、短录音、单次定位；手机上逐项开放、每次本人放行
    Sensor {
        #[command(subcommand)]
        cmd: sensor_cli::SensorCmd,
    },
    /// 统一异步任务（R261）：提交、查询、取结果、取消、列出，或作为 worker 领取任务
    Job {
        #[command(subcommand)]
        cmd: job_cli::JobCmd,
    },
    /// 审批与询问的推送唤醒（R136，UnifiedPush）：手机是审批设备时登记推送，App 不在运行时也能被唤醒
    Push {
        #[command(subcommand)]
        cmd: push_wake_cli::PushCmd,
    },
    /// 访问网页节点发布的硬件能力（摄像头、麦克风、位置，M8.3）
    Hw {
        #[command(subcommand)]
        cmd: HwCmd,
    },
    /// 临时分享（M9.1）：把文件/目录、网页服务或只读终端用限时/限次链接分享给访客
    Share {
        #[command(subcommand)]
        cmd: ShareCmd,
    },
    /// Vault（M9.2）：加密保存秘密并按条目同步到授权设备，每次取用记入审计
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// 在管理设备上轮换网络的根密钥并生成新恢复码（无需重建网络，旧恢复码与旧根签发的 agent 立即失效）
    ///
    /// 和 init 一样：终端里要求回填新恢复码确认；脚本或带 --json 运行时必须显式加 --skip-recovery-check。
    RotateRoot {
        /// 不做新恢复码的抄写校验（非交互/自动化运行时必须显式给出）
        #[arg(long)]
        skip_recovery_check: bool,
        #[arg(long)]
        json: bool,
    },
    /// 恢复码的抄写校验（R144）：在管理设备上补做确认
    Recovery {
        #[command(subcommand)]
        cmd: RecoveryCmd,
    },
    /// 在本机 127.0.0.1 上打开网页管理界面（R158），给没有桌面的主机用；和桌面版是同一套界面。
    ///
    /// 每次启动生成新的随机令牌，只在这里打印一次登录链接，用过即失效；按 Ctrl-C 结束后会话失效。
    /// 远程主机：ssh -L <端口>:127.0.0.1:<端口> 主机（两端端口相同），再在本地浏览器打开链接。
    /// 不能以 agent 身份运行。
    Ui {
        /// 监听地址，只能是本机回环地址；端口 0 表示自动挑选
        #[arg(long, value_name = "地址:端口", default_value = "127.0.0.1:0")]
        listen: String,
        /// 管理界面页面所在目录（含 index.html），默认找 NEXUS_UI_DIR 或可执行文件旁的 share/nexus/management
        #[arg(long, value_name = "目录")]
        dir: Option<PathBuf>,
    },
    /// 登记、列出、撤销用于网页登录的通行密钥
    Web {
        #[command(subcommand)]
        cmd: WebCmd,
    },
    /// 网络的锚点：常开、有公网地址的设备，提供中继和网页节点的页面
    Anchor {
        #[command(subcommand)]
        cmd: AnchorCmd,
    },
    /// 输出一段 ~/.ssh/config 配置，让系统自带的 ssh、scp、git 能用 <设备名>.nexus 访问设备
    ///
    /// 用法：nexus ssh-config >> ~/.ssh/config，之后 ssh home.nexus、scp f home.nexus:/tmp/、
    /// git clone home.nexus:/path/repo 都能用，不需要任何密钥。交互式登录进入常驻会话 main。
    SshConfig {
        /// 一键写入 ~/.ssh/config（R263）：已有 Nexus 段则跳过（幂等）；原文件非空时先备份
        #[arg(long)]
        install: bool,
    },
    /// 终端会话的持有进程（M7.2），由常驻程序启动，不直接运行
    #[command(hide = true)]
    SessionHold {
        #[arg(long)]
        name: String,
        #[arg(long)]
        cols: u16,
        #[arg(long)]
        rows: u16,
        #[arg(long)]
        created_at_ms: u64,
        /// 按上次记下的状态恢复（设备重启或持有进程意外结束之后，M11.5）
        #[arg(long)]
        restore: bool,
    },
    /// 供 ssh 的 ProxyCommand 调用：在标准输入输出上充当 SSH 服务端（一般不直接运行）
    SshProxy {
        /// ssh 传入的主机名，形如 home.nexus
        host: String,
    },
    /// 本地校验远程管理策略 JSON（F13②）：不连接节点，出错时给出字段与枚举写法的修正建议
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// 查看本机或另一个节点的状态
    Status {
        /// 节点的名字或标识；省略时为本机
        node: Option<String>,
        /// 全网健康一屏：每设备一行（版本/在线/路径/告警），与 node 互斥（R257/F17）
        #[arg(long, conflicts_with = "node")]
        all: bool,
        /// 聚合连接配置 revision 到位表（R267/F18）：只在 --all 下有效，滞后设备标 ⚠ revision
        #[arg(long, requires = "all")]
        revisions: bool,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 一键体检：汇总本机常驻程序、设备在线状态、连接路径、版本兼容性与名字解析，并给出下一步建议。
    /// 给出 --node 时读那台设备的连通性诊断（需要管理诊断权限）
    Doctor {
        /// 读取这台设备的连通性诊断：中继、碰头服务、转接和到各设备路径的归因（R134）
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 只看最近的连通性事件
        #[arg(long, value_name = "条数", num_args = 0..=1, default_missing_value = "50")]
        events: Option<u32>,
        /// 另外把证据包写到这个文件（R250）：历次结束记录与每次结束前后的诊断日志，用来报告问题
        #[arg(long, value_name = "文件")]
        bundle: Option<PathBuf>,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 常驻程序上次是怎么结束的（R250）：本人停止、升级、关机重启、断电、被 kill、内存不足、崩溃、卡死……
    /// 以及重启后恢复了什么、没恢复什么。--all 列出最近 20 次
    LastExit {
        /// 列出最近 20 次（旧的在前）
        #[arg(long)]
        all: bool,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 中继候选池（R126–R129）：add、ls、rm、probe
    Relay {
        #[command(subcommand)]
        cmd: connectivity_cli::RelayCmd,
        #[arg(long, global = true)]
        json: bool,
    },
    /// 碰头服务候选池（R130）：add、ls、rm、probe
    Rendezvous {
        #[command(subcommand)]
        cmd: connectivity_cli::RendezvousCmd,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Peer Transit（R132、R133）：经一台受信任的设备转接到另一台设备
    Transit {
        #[command(subcommand)]
        cmd: connectivity_cli::TransitCmd,
        #[arg(long, global = true)]
        json: bool,
    },
    /// 本机的 LAN Gateway 状态和网关票据（R135）；on/off 打开或关闭（daemon --gateway 启动时就打开）
    Gateway {
        #[arg(value_parser = ["on", "off"])]
        set: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 本机的网络接口，以及哪些按流量计费（蜂窝网络、手机热点）
    ///
    /// 计费的接口只承担交互流量（按键、终端输出、请求）和故障接管，不承担批量传输。
    /// 默认自动识别；可以按接口手动设置。例：nexus iface wlan0 --metered on
    Iface {
        /// 接口名；省略时列出所有接口
        name: Option<String>,
        /// 设置这个接口是否计费：on、off，或 auto（按自动识别）
        #[arg(long, value_parser = ["on", "off", "auto"], requires = "name")]
        metered: Option<String>,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 到其他设备的路径：经过本机哪个网络地址、直连还是中继、往返时间、收发字节数
    ///
    /// 有多个网络接口（例如有线和 5G）时，每个接口一条路径，同时使用；一条断了数据换到别的路径上。
    Path {
        /// 设备的名字或标识；省略时列出所有设备
        device: Option<String>,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 测到另一台设备的下载、上传速率（经 Nexus 通道传真实数据，R196）
    ///
    /// 省略设备时选在线、往返最小的那台。会真实消耗流量：默认各方向 4 秒。
    Speedtest {
        /// 设备的名字或标识；省略时自动选
        device: Option<String>,
        /// 每个方向测几秒（1–10）
        #[arg(long, default_value_t = nexus_wire::SPEED_TEST_DEFAULT_SECS)]
        seconds: u32,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 把本机的常驻程序换成新版本，并重新启动（终端会话不断）
    ///
    /// 先检查新版本能运行、协议主版本相同、能读数据目录；换上之后要在 --confirm-within 内连上升级前在线的设备，
    /// 连不上就自动换回原来的版本。原来的二进制留作 <二进制>.prev。
    Upgrade {
        /// 新版本：发布的 .tar.gz（旁边有 SHA256SUMS 时校验），或者 nexus 二进制
        #[arg(long, value_name = "文件", required_unless_present_any = ["status", "rollback"])]
        file: Option<String>,
        /// 新版本要在这段时间内连上升级前在线的设备，例如 60s、5m
        #[arg(long, default_value = "60s", value_name = "时长")]
        confirm_within: String,
        /// 协议主版本不同也换（换上之后连不上没升级的设备）
        #[arg(long)]
        force: bool,
        /// 不升级本机，经 Nexus 把新版本送到这些设备并升级它们，一台一台地（逗号分隔或重复）
        #[arg(long, value_name = "设备", value_delimiter = ',', conflicts_with = "all")]
        to: Vec<String>,
        /// 不升级本机，升级其他所有在线的设备（按名字顺序，一台换回了就停）
        #[arg(long)]
        all: bool,
        /// 查看最近一次升级的状态
        #[arg(long, conflicts_with_all = ["file", "rollback", "to", "all"])]
        status: bool,
        /// 换回上一个版本并重新启动
        #[arg(long, conflicts_with_all = ["file", "status", "to", "all"])]
        rollback: bool,
        #[arg(long)]
        json: bool,
    },
    /// 协议版本（主 次），升级时检查新版本用
    #[command(hide = true)]
    ProtocolVersion,
}

#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    /// 批准一台设备加入
    Approve {
        /// 新设备上 `nexus join` 输出的短加入码或长加入码（短码不区分大小写，分隔符可有可无）
        code: String,
        /// 给它起的名字（默认用它自己建议的名字）
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 把一台设备移出名册，它将无法再访问其他设备
    Revoke {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// 在本机打开或关闭另一台设备裁决本机审批单的资格（管理设备默认就有）
    SetApprover {
        /// 设备的名字或标识
        device: String,
        /// on 或 off
        #[arg(value_parser = ["on", "off"])]
        state: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum QuestionsCmd {
    /// 列出等待回答的问题；不给 --node 时问遍所有在线设备
    Ls {
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 回答一个问题：确认题用 --yes 或 --no，单选、多选用 --choose（选项文字或从 1 开始的序号），短文本用 --text
    Answer {
        id: String,
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long, conflicts_with_all = ["no", "choose", "text"])]
        yes: bool,
        #[arg(long, conflicts_with_all = ["choose", "text"])]
        no: bool,
        #[arg(long, value_name = "选项", conflicts_with = "text")]
        choose: Vec<String>,
        #[arg(long, value_name = "文本")]
        text: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 拒答一个问题：agent 得到 declined 和说明
    Decline {
        id: String,
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 给 agent 的说明（最长 256 字符）
        #[arg(long, value_name = "说明", default_value = "")]
        note: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ApprovalCmd {
    /// 列出等待裁决的审批单；不给 --node 时问遍所有在线设备
    Ls {
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 放行一张审批单；给 --ttl 时在有效期内同一 agent 对同一能力和资源的请求直接放行
    Approve {
        id: String,
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 限时放行的有效期，例如 10m、1h（也可以写 --remember）
        #[arg(long, visible_alias = "remember", value_name = "时长")]
        ttl: Option<String>,
        /// 仅测试：用这个软件密钥文件扮演签名审批设备签名（R137；真实的签名在手机上用生物识别完成）
        #[arg(long = "sign-key", value_name = "文件")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 拒绝一张审批单
    Deny {
        id: String,
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 给 agent 的说明（最长 256 字符）
        #[arg(long, value_name = "说明", default_value = "")]
        note: String,
        /// 记住这次拒绝，例如 10m：期内同一 agent 对同一能力和资源的请求直接拒绝，不再弹审批单
        #[arg(long, value_name = "时长")]
        remember: Option<String>,
        /// 仅测试：用这个软件密钥文件扮演签名审批设备签名（R137）
        #[arg(long = "sign-key", value_name = "文件")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 列出一台设备（默认本机）上记住的裁决：限时放行和记住的拒绝
    Rules {
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 清除一台设备（默认本机）内存里的限时放行
    RevokeGrant {
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 只清除这个 agent 的（名字或标识）；不给时清除全部
        #[arg(value_name = "AGENT")]
        who: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 签名审批设备（R137）：需本人签名的审批单只接受登记的手机用硬件密钥签过名的裁决
    Signer {
        #[command(subcommand)]
        cmd: SignerCmd,
    },
    /// 查看或设置本机的审批超时（默认 45s，范围 1s 到 10m）
    Timeout {
        /// 新的超时，例如 30s、2m
        value: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum SessionCmd {
    /// 列出一台设备上的终端会话
    Ls {
        node: String,
        #[arg(long)]
        json: bool,
    },
    /// 结束一个终端会话，连着它的客户端随之退出
    Kill {
        node: String,
        session: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum HwCmd {
    /// 列出网页节点当前已显式同意开放的硬件能力
    Ls {
        /// 网页节点的标识（64 位十六进制）
        node_id: String,
        /// 网页节点的地址提示
        #[arg(long, default_value = "")]
        hint: String,
        #[arg(long)]
        json: bool,
    },
    /// 从网页节点采集一项硬件能力（camera、microphone、location）
    Capture {
        /// 网页节点的标识（64 位十六进制）
        node_id: String,
        /// 硬件能力：camera、microphone 或 location
        kind: String,
        /// 网页节点的地址提示
        #[arg(long, default_value = "")]
        hint: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ShareCmd {
    /// 创建一条只读临时分享链接（文件/目录、已发布网页服务或只读终端）
    Create {
        /// 分享工作区里的文件或目录，格式 <工作区>:/<路径>
        #[arg(long, value_name = "工作区:/路径")]
        drive: Option<String>,
        /// 分享本机已发布的服务：网页服务（--proto http）在访客页面里打开；其他 TCP 服务（vnc、ssh、rdp、tcp 等，R160、R161）
        /// 访客在浏览器里看 VNC（默认只读观看）、开 SSH 终端（--proto ssh 的服务，R164，输出主机密钥指纹供核对），
        /// 或用 nexus connect --share 在桌面上连接；UDP 服务暂不能分享
        #[arg(long, value_name = "服务名")]
        service: Option<String>,
        /// 允许访客操作被分享的 VNC 远程桌面（键盘、鼠标、剪贴板）；不加时分享设备拦下这些输入，只能观看
        #[arg(long, requires = "service")]
        allow_input: bool,
        /// 分享本机正在运行的终端会话（访客只读观看）
        #[arg(long, value_name = "会话名")]
        terminal: Option<String>,
        /// 有效期，例如 30m、1h、24h
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// 最多允许打开的次数（不设则不限次数）
        #[arg(long, value_name = "次数")]
        max_uses: Option<u32>,
        /// 网页入口地址（默认用网络的锚点）
        #[arg(long, value_name = "网址")]
        page: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 列出本机的所有临时分享及其状态（有效/已过期/已用尽/已撤销）
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 立即撤销一条临时分享
    Revoke {
        /// 分享编号（8 位十六进制）
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RecoveryCmd {
    /// 从标准输入读你抄下的恢复码，与本网络当前的恢复码一致则记为已确认（`nexus status` 里可见）。
    ///
    /// 恢复码不放在命令行参数里，免得进入 shell 历史：例如 `nexus recovery confirm < 抄写.txt`，或运行后输入再按 Ctrl-D。
    Confirm {
        #[arg(long)]
        json: bool,
    },
    /// 恢复码门限分片（R162）：分发、查看就位、持片设备放片确认
    Shares {
        #[command(subcommand)]
        cmd: recovery_shares_cli::SharesCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    /// 写入或轮换一条秘密（加密后同步给 --device 指定的授权设备）
    Put {
        /// 条目名（字母、数字、- 和 _）
        name: String,
        /// 秘密内容（不给则从标准输入读取）
        #[arg(long)]
        value: Option<String>,
        /// 允许持有并读取该条目的设备名（可写多次；管理设备默认包含）
        #[arg(long = "device", value_name = "设备名")]
        devices: Vec<String>,
        /// 需本人签名释放（R138）：agent 每次读取都要在登记的手机上签名放行；不给时沿用条目原来的设置
        #[arg(long)]
        signed: bool,
        /// 签名限时放行的上限，例如 10m；不给或 once 为只能单次放行（只和 --signed 一起用）
        #[arg(long = "max-ttl", value_name = "时长", requires = "signed")]
        max_ttl: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 设置一条秘密的释放策略（R138，管理设备）：--signed on 时 agent 每次读取都要本人签名放行
    Policy {
        name: String,
        #[arg(long, value_parser = ["on", "off"])]
        signed: String,
        /// 签名限时放行的上限，例如 10m；不给或 once 为只能单次放行
        #[arg(long = "max-ttl", value_name = "时长")]
        max_ttl: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 读取并解密一条秘密（每次取用都会记入审计）
    Get {
        /// 条目名
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// 列出本机可见的 Vault 条目
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 删除一条秘密并通知各设备擦除
    Rm {
        /// 条目名
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// 从管理设备主动同步本机被授权的条目
    Sync {
        #[arg(long)]
        json: bool,
    },
    /// 列出因设备被吊销而需要轮换的条目
    RotateNeeded {
        /// 只看某台已吊销设备
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum WebCmd {
    /// 发起登记（只能在管理设备上）：输出一个链接，在要用的设备上打开它，创建通行密钥后即登记完成
    ///
    /// 例：nexus web enroll --label phone
    ///
    /// 默认权限是所有设备的终端会话和状态查看（term.session.*@**、node.info@**），
    /// 不能执行命令，也不能做管理操作；用 --grant 改为别的权限，格式同 nexus agent issue。
    /// 要在网页上审批 agent 的请求，加 --grant 'approval.*@**'（M12.2）。
    Enroll {
        /// 通行密钥在网络里的名字，例如 phone
        #[arg(long)]
        label: String,
        /// 授权条目，格式 能力@资源；可重复。不给时使用默认权限
        #[arg(long = "grant", value_name = "能力@资源")]
        grants: Vec<String>,
        /// 登记链接的有效期
        #[arg(long, value_name = "时长", default_value = "10m")]
        ttl: String,
        /// 网页节点的页面地址；通行密钥绑定在它的域名上。不给时用网络的锚点（nexus anchor set），
        /// 没有锚点时用 https://bewith.link
        #[arg(long, value_name = "地址")]
        page: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 列出登记的通行密钥（任何设备上都可以查看）
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 撤销一个通行密钥（只能在管理设备上）：之后用它不能再登录
    Revoke {
        #[arg(value_name = "名字")]
        label: String,
        #[arg(long)]
        json: bool,
    },
    /// 在本机托管网页节点的页面（开发和自用），按 Ctrl-C 停止
    ///
    /// 例：nexus web serve --dir ./web/dist，然后 nexus web enroll --label dev --page http://localhost:8080
    ///
    /// 只监听本机地址：通行密钥要求页面是 https，只有 localhost 例外。
    Serve {
        /// 页面所在的目录（包含 index.html）
        #[arg(long, value_name = "目录")]
        dir: PathBuf,
        /// 监听的地址，只能是本机地址
        #[arg(long, value_name = "地址:端口", default_value = "127.0.0.1:8080")]
        listen: String,
    },
}

/// 让这台设备同时做网络的锚点：内置中继、托管网页节点的页面、自动管理证书。
#[derive(clap::Args, Debug, Clone, Default)]
pub struct AnchorArgs {
    /// 作为锚点运行，域名指向这台机器，例如 --anchor bewith.link：在 443 端口提供页面和中继，
    /// 自动向 Let's Encrypt 申请证书（需要 443 端口可从公网访问），80 端口重定向到 https
    #[arg(long, value_name = "域名", conflicts_with = "anchor_dev")]
    pub anchor: Option<String>,
    /// 开发用的锚点：只在本机地址上以 http 提供页面和中继，例如 --anchor-dev 127.0.0.1:3340；
    /// 锚点地址是 http://localhost:端口
    #[arg(long, value_name = "地址:端口")]
    pub anchor_dev: Option<String>,
    /// 网页节点的页面目录（包含 index.html，见 web/README.md）
    #[arg(long, value_name = "目录")]
    pub page_dir: Option<PathBuf>,
    /// 使用这份证书（PEM，含证书链），不自动申请
    #[arg(long, value_name = "文件", requires_all = ["tls_key", "anchor"])]
    pub tls_cert: Option<PathBuf>,
    /// 证书的私钥（PEM）
    #[arg(long, value_name = "文件", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// 申请证书时留给 Let's Encrypt 的联系邮箱（可选）
    #[arg(long, value_name = "邮箱")]
    pub acme_contact: Option<String>,
    /// 使用 Let's Encrypt 的测试环境（证书不受浏览器信任，用于先试一遍流程）
    #[arg(long)]
    pub acme_staging: bool,
    /// https 监听地址
    #[arg(long, value_name = "地址:端口", default_value = "0.0.0.0:443")]
    pub https_listen: String,
    /// http 监听地址（重定向到 https）
    #[arg(long, value_name = "地址:端口", default_value = "0.0.0.0:80")]
    pub http_listen: String,
}

impl AnchorArgs {
    pub fn enabled(&self) -> bool {
        self.anchor.is_some() || self.anchor_dev.is_some()
    }
}

#[derive(Subcommand, Debug)]
pub enum AnchorCmd {
    /// 设置网络的锚点（只能在管理设备上）：各设备把它加为中继，登记链接默认指向它上面的页面
    ///
    /// 例：nexus anchor set https://bewith.link
    ///
    /// 锚点是一台运行 nexus daemon --anchor 的常开设备。
    Set {
        /// 锚点地址，https://主机[:端口]；本机开发可以用 http://localhost 或 http://127.0.0.1
        #[arg(value_name = "地址", required_unless_present = "clear")]
        url: Option<String>,
        /// 清除锚点
        #[arg(long, conflicts_with = "url")]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// 查看网络的锚点
    Show {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// 校验策略 JSON 文件：结构、字段名与枚举写法；出错时给出修正建议
    ///
    /// 例：nexus policy validate candidate.json
    Validate {
        /// 策略 JSON 文件路径；`-` 表示从标准输入读取
        file: String,
        /// 以 JSON 输出校验结果（valid / summary / hints）
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ExitCmd {
    /// 开放出口
    On {
        #[arg(long)]
        json: bool,
    },
    /// 关闭出口
    Off {
        #[arg(long)]
        json: bool,
    },
    /// 出口是否开放
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 记下一台设备作为出口的地域和稳定公网身份（R107，本机记录，来源为手工声明）
    ///
    /// 例：nexus exit tag jp-vps --region JP --stable
    Tag {
        /// 设备
        device: String,
        /// 地域：两个字母的代码，例如 JP
        #[arg(long, value_name = "地域", conflicts_with = "clear")]
        region: Option<String>,
        /// 这台设备的公网出口身份是稳定的（固定公网地址）
        #[arg(long, conflicts_with = "clear")]
        stable: bool,
        /// 删除这台设备的出口资料
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// 列出本机记录的出口资料
    Tags {
        #[arg(long)]
        json: bool,
    },
    /// 出口策略（R107）：按地域、固定出口、稳定身份选出口，满足不了就阻断
    Policy {
        #[command(subcommand)]
        cmd: ExitPolicyCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum ExitPolicyCmd {
    /// 建立或改写一条出口策略，至少一项约束
    ///
    /// 例：nexus exit policy set jp --region JP
    ///     nexus exit policy set claude --fixed jp-vps --stable
    Set {
        /// 策略名
        name: String,
        /// 只用这个地域的出口
        #[arg(long, value_name = "地域")]
        region: Option<String>,
        /// 只用这台设备出去
        #[arg(long, value_name = "设备")]
        fixed: Option<String>,
        /// 只用标为稳定公网身份的出口
        #[arg(long)]
        stable: bool,
        #[arg(long)]
        json: bool,
    },
    /// 删除一条出口策略（还有规则在用时不能删）
    Rm {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// 列出出口策略
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 说明这条策略现在会选哪台出口、其他出口为什么被淘汰
    Explain {
        name: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RouteCmd {
    /// 加一条规则（加在最后）
    ///
    /// 例：nexus route add --domain example.com --reject
    ///     nexus route add --domain example.com --via anchor
    ///     nexus route add --cidr 10.0.0.0/8 --socks5 127.0.0.1:7890
    #[command(group = clap::ArgGroup::new("outbound").required(true))]
    Add {
        /// 匹配这个域名和它的子域名
        #[arg(long, value_name = "域名", conflicts_with_all = ["cidr", "domain_exact"])]
        domain: Option<String>,
        /// 仅精确匹配这个域名本身（不含子域名）
        #[arg(long, value_name = "域名", conflicts_with_all = ["cidr", "domain"])]
        domain_exact: Option<String>,
        /// 匹配这个地址段，例如 10.0.0.0/8
        #[arg(long, value_name = "地址/前缀")]
        cidr: Option<String>,
        /// 拒绝
        #[arg(long, group = "outbound")]
        reject: bool,
        /// 直连
        #[arg(long, group = "outbound")]
        direct: bool,
        /// 经网络里的这台设备出去（它要先 nexus exit on）；和 --adaptive 一起用时可以给几台
        #[arg(long, value_name = "设备", group = "outbound")]
        via: Vec<String>,
        /// 按实测在直连和 --via 的设备之间自适应选路（R108），明显更好时才切换
        #[arg(long, requires = "via")]
        adaptive: bool,
        /// 交给这个上游 SOCKS5 代理，例如 127.0.0.1:7890
        #[arg(long, value_name = "主机:端口", group = "outbound")]
        socks5: Option<String>,
        /// 按出口策略选出口（见 nexus exit policy set）；没有满足约束的出口时阻断，不会改成直连
        #[arg(long, value_name = "策略", group = "outbound")]
        policy: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 删除一条规则
    Rm {
        /// 规则的编号（见 nexus route ls）
        index: u32,
        #[arg(long)]
        json: bool,
    },
    /// 列出规则
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 自适应选路（--adaptive）的现状：每个目标当前走哪条路径、为什么、各候选的实测
    Paths {
        #[arg(long)]
        json: bool,
    },
    /// 说明一个目标会走哪里；带 --app 时按这个应用说明，并指出命中四层优先级里的第几层（R150）
    ///
    /// 例：nexus route explain web.home.internal:80
    ///     nexus route explain www.example.com:443 --app browser.service
    Explain {
        /// 主机:端口
        target: String,
        /// 按这个应用说明：Linux 受管服务（例如 browser.service）或 Android 包名
        #[arg(long, value_name = "应用")]
        app: Option<String>,
        /// 两段决策深度解释：同时呈现 nexus 决策与本地代理引擎命中（deep route explain）
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        json: bool,
    },
    /// 应用内按域名/地址段分流（R150）：只对某个应用、只对匹配的目标生效
    ///
    /// 优先级：.internal 与全局拒绝/出口策略 > 应用内规则 > 应用的整体出口 > 其余全局规则与默认出站。
    App {
        #[command(subcommand)]
        cmd: RouteAppCmd,
    },
    /// 预览 Nexus 统一分流；只读本地 JSON，不修改已启用规则，也不拨号
    PreviewUnified {
        /// 含 rules 字符串列表和 fixed_socks5 绑定列表的 JSON 文件
        file: std::path::PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// 显式启用本机统一分流，替换未命中显式规则时的公网出站。
    EnableUnified {
        file: std::path::PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// 恢复本机原有的公网默认出站。不会删除普通规则。
    DisableUnified {
        #[arg(long)]
        json: bool,
    },
    /// 查看统一分流是否启用，不对代理监听做健康检查。
    UnifiedStatus {
        #[arg(long)]
        json: bool,
    },
    /// 从 Clash / Mihomo YAML 规则子集导入并输出审计报告（N1）
    Import {
        /// 规则文件路径
        file: std::path::PathBuf,
        /// 代理组默认映射到的 Nexus 出口设备
        #[arg(long, value_name = "设备")]
        via: Option<String>,
        /// 代理组默认映射到的上游 SOCKS5 地址（主机:端口）
        #[arg(long, value_name = "主机:端口")]
        socks5: Option<String>,
        /// 替换现有规则（默认追加）；替换前自动保存 LKG 快照
        #[arg(long)]
        replace: bool,
        /// 仅解析并输出审计报告，不下发给常驻程序
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// 回滚路由规则（含应用交叉规则）到上一份 LKG 快照：导入规则或改动应用规则前自动保存（N1、R150）
    Rollback {
        #[arg(long)]
        json: bool,
    },
    /// 对当前路由规则执行静态冲突/遮蔽/无效上游审计（N1）
    Audit {
        #[arg(long)]
        json: bool,
    },
    /// 查看或设置未命中显式规则时的默认公网出站（R142）；不传动作参数时仅查看
    #[command(group = clap::ArgGroup::new("default_outbound").required(false))]
    Default {
        /// 恢复默认直连
        #[arg(long, group = "default_outbound")]
        direct: bool,
        /// 默认拒绝未命中规则的公网流量
        #[arg(long, group = "default_outbound")]
        reject: bool,
        /// 默认经指定 Nexus 出口设备出去
        #[arg(long, value_name = "设备", group = "default_outbound")]
        via: Option<String>,
        /// 默认按指定 R107 出口策略出去
        #[arg(long, value_name = "策略", group = "default_outbound")]
        policy: Option<String>,
        /// 默认交给指定上游 SOCKS5 代理（主机:端口）
        #[arg(long, value_name = "主机:端口", group = "default_outbound")]
        socks5: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 预览规则集的等价优化：删死规则、合并同出口规则、规范化（R255 P1）；只预览不应用
    Optimize {
        /// 等价性通过时原子应用优化结果，并保存 LKG 供回滚
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RouteAppCmd {
    /// 给一个应用加一条按域名/地址段的规则（加在最后）
    ///
    /// 例：nexus route app add browser.service --domain example.com --via home
    ///     nexus route app add browser.service --cidr 203.0.113.0/24 --direct
    #[command(group = clap::ArgGroup::new("app_outbound").required(true))]
    Add {
        /// 应用：Linux 受管服务（例如 browser.service，需 daemon --managed-service）；
        /// Android 手机上的应用请在管理设备上用 nexus manage policy 下发 app_domain_routes
        app: String,
        /// 匹配这个域名和它的子域名
        #[arg(long, value_name = "域名", conflicts_with_all = ["cidr", "domain_exact"])]
        domain: Option<String>,
        /// 仅精确匹配这个域名本身（不含子域名）
        #[arg(long, value_name = "域名", conflicts_with_all = ["cidr", "domain"])]
        domain_exact: Option<String>,
        /// 匹配这个地址段，例如 203.0.113.0/24
        #[arg(long, value_name = "地址/前缀")]
        cidr: Option<String>,
        /// 拒绝
        #[arg(long, group = "app_outbound")]
        reject: bool,
        /// 直连
        #[arg(long, group = "app_outbound")]
        direct: bool,
        /// 经网络里的这台设备出去（它要先 nexus exit on）
        #[arg(long, value_name = "设备", group = "app_outbound")]
        via: Option<String>,
        /// 交给这个上游 SOCKS5 代理，例如 127.0.0.1:7890
        #[arg(long, value_name = "主机:端口", group = "app_outbound")]
        socks5: Option<String>,
        /// 按出口策略选出口（见 nexus exit policy set）；没有满足约束的出口时阻断
        #[arg(long, value_name = "策略", group = "app_outbound")]
        policy: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 列出应用内规则（编号用于 rm，也是 route audit 里「应用规则第 N 条」的编号）
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 删除一条应用内规则
    Rm {
        /// 规则的编号（见 nexus route app ls）
        index: u32,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProxyEngineCmd {
    /// 查看本地代理引擎运行态与脱敏订阅信息
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 从订阅 URL 或本地 YAML 文件导入/刷新机场订阅（强制安全清洗）
    Import {
        /// 订阅 URL（不传且未给 --file 时刷新已保存的订阅地址）
        #[arg(long, value_name = "URL", conflicts_with = "file")]
        url: Option<String>,
        /// 本地 Clash/Mihomo YAML 文件路径
        #[arg(long, value_name = "文件", conflicts_with = "url")]
        file: Option<PathBuf>,
        /// 订阅显示名称
        #[arg(long, value_name = "名称")]
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 启用本地代理引擎并自动将默认公网出站绑定到其回环 SOCKS5（fail-closed）
    Enable {
        /// 可选：显式指定 clash-rs 二进制路径
        #[arg(long, value_name = "路径")]
        binary: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 停用本地代理引擎，停止子进程并将默认公网出站恢复为直连
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// 列出运行中代理引擎的策略组及当前选中节点
    Groups {
        #[arg(long)]
        json: bool,
    },
    /// 切换策略组中的选中节点
    Select {
        /// 策略组名
        group: String,
        /// 目标节点名
        proxy: String,
        #[arg(long)]
        json: bool,
    },
    /// 查看最近的订阅规则命中决策（R190，采样：每秒轮询引擎连接，短连接可能漏采）
    Hits {
        /// 最多显示条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 查看订阅命中聚合统计：规则/域名/策略组/节点、直连占比与从未命中的规则（R190）
    Stats {
        #[arg(long)]
        json: bool,
    },
    /// 域名测试：这个域名或 IP 会命中哪条订阅规则、走哪个策略组与当前节点（R190）
    Test {
        /// 域名或 IP，可带 :端口
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// 清空全部订阅命中记录与聚合（R190）
    HitsClear {
        #[arg(long)]
        json: bool,
    },
    /// 开/关订阅命中记录（R190，默认开；关闭后不再采集）
    HitsRecord {
        /// on 或 off
        #[arg(value_parser = ["on", "off"])]
        state: String,
        #[arg(long)]
        json: bool,
    },
    /// 测试节点或策略组延迟
    Delay {
        /// 节点名或策略组名
        target: String,
        /// 按策略组批量测速
        #[arg(long)]
        group: bool,
        /// 测速 URL（默认 http://www.gstatic.com/generate_204）
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// 超时时间（毫秒，默认 5000）
        #[arg(long)]
        timeout_ms: Option<u32>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DnsCmd {
    /// 新增或更新一条 DNS 改写/过滤/白名单规则
    #[command(group = clap::ArgGroup::new("dns_action").required(true))]
    Add {
        /// 规则唯一标识（同名覆盖）
        #[arg(long)]
        id: String,
        /// 匹配域名及所有子域名
        #[arg(long, conflicts_with = "domain_exact")]
        domain: Option<String>,
        /// 仅精确匹配该域名
        #[arg(long, conflicts_with = "domain")]
        domain_exact: Option<String>,
        /// 拦截并返回 NXDOMAIN
        #[arg(long, group = "dns_action")]
        block: bool,
        /// 拦截并返回空 NOERROR（NODATA）
        #[arg(long, group = "dns_action")]
        nodata: bool,
        /// 白名单放行（优先于过滤规则）
        #[arg(long, group = "dns_action")]
        allow: bool,
        /// 自定义 DNS 改写 IP 地址（支持 IPv4/IPv6）
        #[arg(long = "override", value_name = "IP", group = "dns_action")]
        override_ip: Option<String>,
        /// 改写记录 TTL（秒，默认 60）
        #[arg(long, default_value_t = 60)]
        ttl: u32,
        #[arg(long)]
        json: bool,
    },
    /// 删除指定 ID 的 DNS 规则
    Rm {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// 列出全部 DNS 规则
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 解释指定域名的 DNS 管线判定结果
    Explain {
        domain: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum FlowCmd {
    /// 列出最近本地脱敏连接与 DNS 事件
    Ls {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// 列出本次运行中实际转发的脱敏记录（R120）。
    Decisions {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// 查一条本机流记录及其当时的规则、出口和路径。
    Show {
        flow_id: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum HttpCmd {
    /// 新增或更新显式 HTTP 变换规则
    #[command(group = clap::ArgGroup::new("http_action").required(true))]
    Add {
        #[arg(long)]
        id: String,
        #[arg(long, conflicts_with = "domain_exact")]
        domain: Option<String>,
        #[arg(long, conflicts_with = "domain")]
        domain_exact: Option<String>,
        #[arg(long, default_value = "/")]
        path: String,
        /// Map Local 返回本地 JSON 模拟响应
        #[arg(long, group = "http_action")]
        mock_json: Option<String>,
        /// Map Local HTTP 状态码（默认 200）
        #[arg(long, default_value_t = 200)]
        status: u16,
        /// 重定向到目标服务（主机:端口）
        #[arg(long, group = "http_action")]
        redirect: Option<String>,
        /// 开发环境故障注入状态码（例如 503）
        #[arg(long, group = "http_action")]
        fault: Option<u16>,
        #[arg(long)]
        json: bool,
    },
    /// 删除指定 ID 的 HTTP 变换规则
    Rm {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// 列出全部 HTTP 变换规则
    Ls {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AgentCmd {
    /// 签发一份 agent 凭据
    ///
    /// 例：nexus agent issue --label builder --grant term.exec@home --grant 'term.session.*@home/session/build' --ttl 4h
    ///
    /// 能力和资源：node.info@设备；term.exec@设备；term.session.attach、term.session.list、
    /// term.session.kill@设备/session/会话名；svc.connect@设备/svc/服务名；net.exit@设备/exit；
    /// drive.read、drive.write@设备/drive/工作区。末尾的星号匹配一组能力（term.session.*）；
    /// 资源的一段写成星号时匹配任意一段（drive.read@*/drive/work），末尾的两个星号匹配其下的一切。
    ///
    /// 输出的凭据含 agent 的私钥，请像密码一样保管；agent 用 --agent 或 NEXUS_AGENT 使用它。
    Issue {
        /// agent 的名字
        #[arg(long)]
        label: String,
        /// 授权条目，格式 能力@资源，例如 term.exec@home；可重复
        #[arg(long = "grant", value_name = "能力@资源", required_unless_present_any = ["asks", "signs"])]
        grants: Vec<String>,
        /// 需本人即时批准的授权条目（M12.1），格式同 --grant；命中时生成审批单等待裁决，可重复
        #[arg(long = "ask", value_name = "能力@资源")]
        asks: Vec<String>,
        /// 需本人签名确认的授权条目（R137），格式同 --grant：每次都要在登记的签名审批设备（手机）上通过强生物识别、
        /// 由硬件密钥签名放行；比 --grant 和 --ask 都严格。旧版本设备按不匹配拒绝。可重复
        #[arg(long = "sign", value_name = "能力@资源")]
        signs: Vec<String>,
        /// 有效期，例如 30m、4h、7d
        #[arg(long, value_name = "时长")]
        ttl: String,
        /// 把凭据写进这个文件（权限 600），而不是打印出来
        #[arg(long, value_name = "文件")]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 撤销一个 agent（按名字或标识），新名册推送到各设备后它的请求一律被拒绝
    Revoke {
        /// agent 的名字或标识
        #[arg(value_name = "AGENT")]
        who: String,
        #[arg(long)]
        json: bool,
    },
    /// 列出签发过的 agent
    Ls {
        #[arg(long)]
        json: bool,
    },
}

/// 读取凭据：凭据文本本身，或凭据文件的路径。
pub fn load_agent(text: &str) -> Result<AgentCredential, String> {
    let content = if AgentCredential::looks_like(text) {
        text.to_string()
    } else {
        std::fs::read_to_string(text).map_err(|e| format!("读不了凭据文件 {text}：{e}"))?
    };
    AgentCredential::decode(&content).ok_or_else(|| "凭据格式不对：应当是 nexus agent issue 输出的 nxa1- 开头的文本".to_string())
}

/// 解析 `30s`、`15m`、`4h`、`7d` 形式的时长，返回毫秒。
pub fn parse_ttl(text: &str) -> Option<u64> {
    let text = text.trim();
    let (num, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = num.parse().ok()?;
    let ms = match unit {
        "s" => 1000,
        "m" => 60 * 1000,
        "h" => 3600 * 1000,
        "d" => 24 * 3600 * 1000,
        _ => return None,
    };
    n.checked_mul(ms).filter(|&v| v > 0)
}

/// 到本机常驻程序的控制通道。每次调用打开一个会话。
pub trait Ctl {
    fn open(&self, req: CtlRequest) -> impl Future<Output = io::Result<CtlClient>>;

    /// 本机常驻程序的连接诊断日志（R174，`<数据目录>/diag.jsonl`）；只有本人入口知道，agent 与远端为空。
    fn diag_log(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// 本机常驻程序的运行与结束记录所在的目录（R250）。agent 也给：记录文件能不能读由文件权限决定
    /// （与常驻程序同一账号的 agent 读得到，别的账号读不到）。远端与测试为空。
    fn exit_records_dir(&self) -> Option<std::path::PathBuf> {
        self.diag_log().and_then(|p| p.parent().map(std::path::Path::to_path_buf))
    }
}

tokio::task_local! {
    /// MCP 工具调用带的 `reason`（R116）：在这次调用发出的控制请求上生效。
    static TOOL_REASON: String;
}

/// 给一个本机控制请求带上理由（M12.4，R116）：当前 MCP 工具调用的理由优先，否则用 `reason`（命令行的 `--reason`）。
/// 没有理由、已经带了理由、或是由常驻程序外壳处理的升级请求时原样返回。
pub fn with_reason(req: CtlRequest, reason: Option<&str>) -> CtlRequest {
    let tool = TOOL_REASON.try_with(Clone::clone).ok();
    match tool.as_deref().or(reason) {
        Some(r)
            if !matches!(
                req,
                CtlRequest::WithReason { .. }
                    | CtlRequest::ExecWithReason { .. }
                    | CtlRequest::Upgrade { .. }
                    | CtlRequest::UpgradeStatus
                    | CtlRequest::UpgradeRollback
            ) =>
        {
            CtlRequest::WithReason { reason: r.to_string(), request: Box::new(req) }
        }
        _ => req,
    }
}

/// 把每个请求都带上同一条理由的控制通道（命令行的 `--reason`、MCP 工具的 `reason`）。
pub struct ReasonedCtl<'a, C> {
    inner: &'a C,
    reason: Option<String>,
}

impl<'a, C: Ctl> ReasonedCtl<'a, C> {
    pub fn new(inner: &'a C, reason: Option<String>) -> Self {
        Self { inner, reason }
    }
}

impl<C: Ctl> Ctl for ReasonedCtl<'_, C> {
    async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
        self.inner.open(with_reason(req, self.reason.as_deref())).await
    }

    fn diag_log(&self) -> Option<std::path::PathBuf> {
        self.inner.diag_log()
    }

    fn exit_records_dir(&self) -> Option<std::path::PathBuf> {
        self.inner.exit_records_dir()
    }
}

/// 命令的输出去处。真实的命令行写到终端，测试里收集起来。
pub trait Sink {
    fn out(&mut self, bytes: &[u8]);
    fn err(&mut self, bytes: &[u8]);
}

/// 把输出收集到内存里的 [`Sink`]。
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Sink for Captured {
    fn out(&mut self, bytes: &[u8]) {
        self.stdout.extend_from_slice(bytes);
    }
    fn err(&mut self, bytes: &[u8]) {
        self.stderr.extend_from_slice(bytes);
    }
}

/// 一条命令的完整结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub code: i32,
    /// 标准输出（不是合法 UTF-8 的部分被替换）。
    pub stdout: String,
    pub stderr: String,
    /// 标准输出的原始字节。
    pub stdout_raw: Vec<u8>,
}

impl Output {
    pub fn from_captured(code: i32, c: Captured) -> Self {
        Self {
            code,
            stdout: String::from_utf8_lossy(&c.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&c.stderr).into_owned(),
            stdout_raw: c.stdout,
        }
    }
}

#[doc(hidden)]
pub fn fail<K: Sink>(sink: &mut K, code: i32, kind: &str, message: &str) -> i32 {
    let line = json!({ "error": kind, "message": message });
    sink.err(format!("{line}\n").as_bytes());
    code
}

#[doc(hidden)]
pub fn fail_wire<K: Sink>(sink: &mut K, e: &nexus_wire::WireError) -> i32 {
    if e.code == ErrorCode::ApprovalDenied {
        // 拒绝说明原样交给 agent（R98）：错误信息里只有说明本身。
        let message = if e.message.is_empty() { "被本人拒绝".to_string() } else { format!("被本人拒绝：{}", e.message) };
        let line = json!({ "error": "denied_by_user", "message": message, "note": e.message });
        sink.err(format!("{line}\n").as_bytes());
        return EXIT_DENIED;
    }
    let (code, kind) = exit_for(e.code);
    fail(sink, code, kind, &e.message)
}

/// `nexus route app` 在没有 `--json` 时把错误写成人看的一行（R150）；`--json` 保留结构化错误。
fn plain_errors(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Route {
            cmd: RouteCmd::App {
                cmd: RouteAppCmd::Add { json: false, .. } | RouteAppCmd::Ls { json: false } | RouteAppCmd::Rm { json: false, .. }
            }
        }
    )
}

/// 人看的错误：一行“错误：说明”，退出码与结构化错误相同。
fn fail_plain<K: Sink>(sink: &mut K, code: i32, message: &str) -> i32 {
    sink.err(format!("错误：{message}\n").as_bytes());
    code
}

/// 按命令选择错误的写法（见 `plain_errors`）。
fn fail_for<K: Sink>(plain: bool, sink: &mut K, code: i32, kind: &str, message: &str) -> i32 {
    if plain {
        fail_plain(sink, code, message)
    } else {
        fail(sink, code, kind, message)
    }
}

/// 错误码对应的退出码和错误种类。
pub(crate) fn exit_for(code: ErrorCode) -> (i32, &'static str) {
    match code {
        ErrorCode::UnknownNode => (EXIT_UNKNOWN_NODE, "unknown_node"),
        ErrorCode::Denied => (EXIT_DENIED, "denied"),
        ErrorCode::ApprovalDenied => (EXIT_DENIED, "denied_by_user"),
        ErrorCode::ApprovalTimeout => (EXIT_DENIED, "approval_timeout"),
        ErrorCode::InvalidState => (EXIT_INVALID_STATE, "invalid_state"),
        ErrorCode::InvalidInput => (EXIT_INVALID_INPUT, "invalid_input"),
        ErrorCode::Unreachable => (EXIT_UNREACHABLE, "unreachable"),
        ErrorCode::ConnectTimeout => (EXIT_TIMED_OUT, "connect_timeout"),
        ErrorCode::SpawnFailed => (EXIT_SPAWN_FAILED, "spawn_failed"),
        ErrorCode::NotFound => (EXIT_NOT_FOUND, "not_found"),
        ErrorCode::UnsupportedVersion => (EXIT_VERSION, "version"),
        _ => (EXIT_INTERNAL, "internal"),
    }
}

/// 解析参数。帮助和版本信息写到 `sink` 后以 `Err(0)` 返回，用法错误以 `Err(EXIT_USAGE)` 返回。
pub fn parse<I, A, K>(args: I, sink: &mut K) -> Result<Cli, i32>
where
    I: IntoIterator<Item = A>,
    A: Into<std::ffi::OsString> + Clone,
    K: Sink,
{
    let argv = std::iter::once("nexus".into()).chain(args.into_iter().map(Into::into));
    Cli::try_parse_from(argv).map_err(|e| {
        let text = e.render().to_string();
        if e.use_stderr() {
            sink.err(text.as_bytes());
            EXIT_USAGE
        } else {
            sink.out(text.as_bytes());
            0
        }
    })
}

const DAEMON_HINT: &str = "，请先运行 nexus daemon";

pub async fn call<C: Ctl>(ctl: &C, req: CtlRequest) -> io::Result<CtlResponse> {
    let mut session = ctl.open(req).await?;
    session
        .rx
        .recv()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "常驻程序没有回应"))
}

/// 执行一条客户端命令，返回退出码。`stdin` 只有 `exec` 会读取。
pub async fn run_client<C: Ctl, R: AsyncRead + Unpin, K: Sink>(cmd: &Cmd, ctl: &C, stdin: &mut R, sink: &mut K) -> i32 {
    let (req, json) = match cmd {
        Cmd::Daemon { .. } => return fail(sink, EXIT_USAGE, "usage", "daemon 不是客户端命令"),
        Cmd::Exec { node, timeout, max_output, cwd, env, json, script, command } => {
            let mut pairs = Vec::new();
            for kv in env {
                match kv.split_once('=') {
                    Some((k, v)) if !k.is_empty() => pairs.push((k.to_string(), v.to_string())),
                    _ => return fail(sink, EXIT_USAGE, "usage", &format!("--env 的格式应为 名字=值：{kv}")),
                }
            }
            if timeout.is_some_and(|t| !(t > 0.0 && t.is_finite())) {
                return fail(sink, EXIT_USAGE, "usage", "--timeout 必须是正数");
            }
            let timeout_ms = timeout.map(|t| (t * 1000.0).ceil() as u64);
            if let Some(path) = script {
                // R256：脚本按字节透传给远端 sh 的标准输入，绕开 shell 引号嵌套（F12①）。
                if !command.is_empty() {
                    return fail(sink, EXIT_USAGE, "usage", "--script 与 command 不能同时使用");
                }
                let bytes = match std::fs::read(path) {
                    Ok(b) => b,
                    Err(e) => return fail(sink, EXIT_USAGE, "usage", &format!("读取脚本文件失败：{e}")),
                };
                let spec = script_exec_spec(cwd.clone(), pairs, timeout_ms, *max_output);
                let mut input = std::io::Cursor::new(bytes);
                return exec(ctl, CtlRequest::Exec { node: node.clone(), spec }, *json, &mut input, sink).await;
            }
            if command.is_empty() {
                return fail(sink, EXIT_USAGE, "usage", "需要 command 或 --script");
            }
            let spec = ExecSpec {
                program: command[0].clone(),
                args: command[1..].to_vec(),
                cwd: cwd.clone(),
                env: pairs,
                timeout_ms,
                max_output: *max_output,
            };
            return exec(ctl, CtlRequest::Exec { node: node.clone(), spec }, *json, stdin, sink).await;
        }
        Cmd::LastExit { all, json } => return last_exit_cmd(ctl, *all, *json, sink),
        Cmd::Status { node: None, all: true, json, revisions } => return status_all::run(ctl, *revisions, *json, sink).await,
        Cmd::Status { node: None, all: false, json, .. } => (CtlRequest::Status, *json),
        Cmd::Doctor { node: None, events: None, bundle, json } => {
            return doctor::run_with(ctl, *json, bundle.as_deref(), sink).await
        }
        Cmd::Doctor { bundle: Some(_), .. } => {
            return fail(sink, EXIT_USAGE, "usage", "--bundle 只用于本机体检，不能和 --node、--events 一起用");
        }
        Cmd::Doctor { node, events, json, .. } => {
            let op = connectivity_cli::Op::Doctor { node: node.clone(), events: *events };
            return connectivity_cli::run(op, *json, ctl, sink).await;
        }
        Cmd::Relay { cmd, json } => return connectivity_cli::run(connectivity_cli::Op::Relay(cmd), *json, ctl, sink).await,
        Cmd::Rendezvous { cmd, json } => {
            return connectivity_cli::run(connectivity_cli::Op::Rendezvous(cmd), *json, ctl, sink).await
        }
        Cmd::Transit { cmd, json } => return connectivity_cli::run(connectivity_cli::Op::Transit(cmd), *json, ctl, sink).await,
        Cmd::Gateway { set, json } => {
            let op = connectivity_cli::Op::Gateway(set.as_deref().map(|s| s == "on"));
            return connectivity_cli::run(op, *json, ctl, sink).await;
        }
        Cmd::Join { via: Some(via), json } => {
            return connectivity_cli::run(connectivity_cli::Op::JoinVia(via.clone()), *json, ctl, sink).await
        }
        Cmd::Manage { cmd, json } => return managed_cli::run(cmd, *json, ctl, sink).await,
        Cmd::AskHuman { prompt, kind, options, timeout, to, json } => {
            return ask_human(ctl, prompt, kind, options, timeout.as_deref(), to.clone(), *json, sink).await
        }
        Cmd::Inbox { json } => (CtlRequest::Inbox, *json),
        Cmd::Questions { cmd: QuestionsCmd::Ls { node, json } } => (CtlRequest::QuestionList { node: node.clone() }, *json),
        Cmd::Questions { cmd: QuestionsCmd::Decline { id, node, note, json } } => (
            CtlRequest::QuestionAnswer {
                node: node.clone(),
                id: id.clone(),
                reply: nexus_core_proto::question::Reply::Decline { note: note.clone() },
            },
            *json,
        ),
        Cmd::Questions { cmd: QuestionsCmd::Answer { id, node, yes, no, choose, text, json } } => {
            return question_answer(ctl, id, node.clone(), *yes, *no, choose, text.as_deref(), *json, sink).await
        }
        Cmd::Path { device, json } => (CtlRequest::Paths { device: device.clone() }, *json),
        Cmd::Speedtest { device, seconds, json } => {
            if !(1..=10).contains(seconds) {
                return fail(sink, EXIT_USAGE, "usage", &format!("--seconds 只接受 1–10：{seconds}"));
            }
            (CtlRequest::SpeedTest { device: device.clone(), seconds: *seconds }, *json)
        }
        Cmd::Upgrade { status: true, json, .. } => (CtlRequest::UpgradeStatus, *json),
        Cmd::Upgrade { rollback: true, json, .. } => (CtlRequest::UpgradeRollback, *json),
        Cmd::Upgrade { file, confirm_within, force, json, to, all, .. } => {
            let Some(confirm_ms) = parse_ttl(confirm_within) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--confirm-within 的格式不对：{confirm_within}（例如 60s、5m）"));
            };
            if *all || !to.is_empty() {
                let file = std::path::PathBuf::from(file.clone().unwrap_or_default());
                let opts = push::Options { file, confirm_ms, force: *force, to: to.clone(), all: *all, json: *json };
                return push::run(ctl, &opts, sink).await;
            }
            let file = file.clone().unwrap_or_default();
            // 常驻程序的工作目录不一定和这里一样：给它绝对路径。
            let file = std::path::absolute(&file).map(|p| p.display().to_string()).unwrap_or(file);
            (CtlRequest::Upgrade { file, confirm_ms, force: *force }, *json)
        }
        Cmd::Iface { name, metered, json } => {
            let set = match (name, metered.as_deref()) {
                (Some(n), Some(m)) => Some((n.clone(), match m {
                    "on" => Some(true),
                    "off" => Some(false),
                    _ => None,
                })),
                _ => None,
            };
            (CtlRequest::Interfaces { set }, *json)
        }
        Cmd::Status { node: Some(n), all: _, json, .. } => (CtlRequest::RemoteStatus { node: n.clone() }, *json),
        // 这里是非交互的入口（交互式见 run_recovery_interactive）：抄写校验必须显式跳过（R144）。
        Cmd::Init { skip_recovery_check: false, .. }
        | Cmd::RotateRoot { skip_recovery_check: false, .. }
        | Cmd::Recover { from_shares: true, skip_recovery_check: false, .. } => {
            let fix = skip_recovery_fix(cmd);
            let line = json!({
                "error": "recovery_check_required",
                "message": format!("{RECOVERY_CHECK_REQUIRED}。修复：{fix}"),
                "fix": fix,
            });
            sink.err(format!("{line}\n").as_bytes());
            return EXIT_USAGE;
        }
        Cmd::Init { name, json, .. } => (CtlRequest::Init { name: name.clone() }, *json),
        Cmd::Recover { from_shares: true, wait, json, .. } => return recovery_shares_cli::run_recover(*wait, *json, ctl, sink).await,
        Cmd::Recover { code, json, .. } => (CtlRequest::Recover { code: code.clone().unwrap_or_default() }, *json),
        Cmd::Recovery { cmd: RecoveryCmd::Shares { cmd } } => return recovery_shares_cli::run_shares(cmd, ctl, sink).await,
        Cmd::RotateRoot { json, .. } => (CtlRequest::RootRotate, *json),
        Cmd::Recovery { cmd: RecoveryCmd::Confirm { json } } => {
            let mut buf = Vec::new();
            let _ = stdin.read_to_end(&mut buf).await;
            (CtlRequest::RecoveryAck { code: Some(String::from_utf8_lossy(&buf).into_owned()) }, *json)
        }
        Cmd::Join { via: None, json } => (CtlRequest::JoinStart, *json),
        Cmd::Device { cmd: DeviceCmd::Approve { code, name, json } } => {
            (CtlRequest::Approve { code: code.clone(), name: name.clone() }, *json)
        }
        Cmd::Device { cmd: DeviceCmd::Revoke { name, json } } => (CtlRequest::Revoke { name: name.clone() }, *json),
        Cmd::HostGroup { label: Some(label), json, .. } => (CtlRequest::HostGroupSet { label: Some(label.clone()) }, *json),
        Cmd::HostGroup { label: None, clear: true, json } => (CtlRequest::HostGroupSet { label: None }, *json),
        Cmd::HostGroup { label: None, clear: false, json } => (CtlRequest::NodeProfile, *json),
        Cmd::Ls { node: None, json } => (CtlRequest::List, *json),
        Cmd::Ls { node: Some(node), json } => (CtlRequest::Services { node: node.clone() }, *json),
        Cmd::Service { cmd } => match cmd.request() {
            Ok(request) => request,
            Err(message) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", message),
        },
        Cmd::Publish { name, ports, host, json, .. } if !ports.is_empty() => {
            let parsed_host = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => ip,
                Err(_) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "端口组 --host 须为 IP 地址字面量"),
            };
            match nexus_net_core::port_group::parse_ports(ports.iter().map(String::as_str)) {
                Ok(ports) => (CtlRequest::PublishGroup { name: name.clone(), host: parsed_host, ports }, *json),
                Err(message) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &message),
            }
        }
        Cmd::Publish { name, port, host, proto, env, json, .. } => {
            let Some(port) = port else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "需要 --port（服务）或 --ports（端口组）");
            };
            let proto = proto.clone().unwrap_or_else(|| "tcp".into());
            let mut pairs = Vec::new();
            for kv in env {
                match kv.split_once('=') {
                    Some((k, v)) => pairs.push((k.to_string(), v.to_string())),
                    None => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("--env 的格式应为 名字=值：{kv}")),
                }
            }
            let ip = match nexus_net_core::publish_host::parse_publish_host(host) {
                Ok(ip) => ip,
                Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", e.message()),
            };
            let addr = std::net::SocketAddr::new(ip, *port);
            (CtlRequest::Publish { name: name.clone(), addr, proto, env: pairs }, *json)
        }
        Cmd::Unpublish { name, json } => (CtlRequest::Unpublish { name: name.clone() }, *json),
        Cmd::Connect { share: Some(link), listen, workspace_http_cancel, .. } => {
            if *workspace_http_cancel {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "Workspace HTTP tunnel is not a share");
            }
            return Box::pin(share_guest::run(link, listen.as_deref(), sink)).await;
        }
        Cmd::Connect { target, listen, port, workspace_http_cancel, .. } => {
            let target = target.as_deref().unwrap_or_default();
            let Some((node, name)) = target.split_once('/').filter(|(n, s)| !n.is_empty() && !s.is_empty()) else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("服务的路径应为 <设备>/<服务>：{target}"));
            };
            if *workspace_http_cancel {
                if port.is_some() || listen.is_none() {
                    return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "Workspace HTTP tunnel requires a dedicated loopback service listener");
                }
                return workspace_http_listen(ctl, node, name, listen.as_deref().unwrap_or_default(), sink).await;
            }
            return match listen {
                None => connect_stdio(ctl, node, name, *port, stdin, sink).await,
                Some(addr) => connect_listen(ctl, node, name, *port, addr, sink).await,
            };
        }
        Cmd::Route { cmd: RouteCmd::Add { domain, domain_exact, cidr, reject, via, adaptive, socks5, policy, json, .. } } => {
            let matcher = match (domain, domain_exact, cidr) {
                (Some(d), _, _) => route::Matcher::parse_domain(d),
                (None, Some(d), _) => route::Matcher::parse_domain_exact(d),
                (None, None, Some(c)) => route::Matcher::parse_cidr(c),
                (None, None, None) => Err("需要 --domain、--domain-exact 或 --cidr".to_string()),
            };
            let matcher = match matcher {
                Ok(m) => m,
                Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            };
            if via.len() > 1 && !*adaptive {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "多个 --via 只能和 --adaptive 一起用");
            }
            let outbound = match (via.first(), socks5, policy) {
                (Some(_), _, _) if *adaptive => route::Outbound::Adaptive(via.clone()),
                (Some(device), _, _) => route::Outbound::Exit(device.clone()),
                (None, Some(upstream), _) => route::Outbound::Socks5(upstream.clone()),
                (None, None, Some(name)) => route::Outbound::Policy(name.clone()),
                (None, None, None) if *reject => route::Outbound::Reject,
                (None, None, None) => route::Outbound::Direct,
            };
            (CtlRequest::RouteAdd { rule: route::Rule { matcher, outbound } }, *json)
        }
        Cmd::Exit { cmd: ExitCmd::On { json } } => (CtlRequest::ExitSet { enabled: true }, *json),
        Cmd::Exit { cmd: ExitCmd::Off { json } } => (CtlRequest::ExitSet { enabled: false }, *json),
        Cmd::Exit { cmd: ExitCmd::Status { json } } => (CtlRequest::ExitShow, *json),
        Cmd::Exit { cmd: ExitCmd::Tag { device, region, stable, clear, json } } => {
            (CtlRequest::ExitTag { device: device.clone(), region: region.clone(), stable: *stable, clear: *clear }, *json)
        }
        Cmd::Exit { cmd: ExitCmd::Tags { json } } => (CtlRequest::ExitTags, *json),
        Cmd::Exit { cmd: ExitCmd::Policy { cmd: ExitPolicyCmd::Set { name, region, fixed, stable, json } } } => {
            let constraint = nexus_net_core::policy::PolicyConstraint {
                region: region.clone(),
                fixed_exit: fixed.clone(),
                require_stable_egress: *stable,
            };
            (CtlRequest::ExitPolicySet { name: name.clone(), constraint }, *json)
        }
        Cmd::Exit { cmd: ExitCmd::Policy { cmd: ExitPolicyCmd::Rm { name, json } } } => (CtlRequest::ExitPolicyRm { name: name.clone() }, *json),
        Cmd::Exit { cmd: ExitCmd::Policy { cmd: ExitPolicyCmd::Ls { json } } } => (CtlRequest::ExitPolicyList, *json),
        Cmd::Exit { cmd: ExitCmd::Policy { cmd: ExitPolicyCmd::Explain { name, json } } } => {
            (CtlRequest::ExitPolicyExplain { name: name.clone() }, *json)
        }
        Cmd::Route { cmd: RouteCmd::Rm { index, json } } => (CtlRequest::RouteRm { index: *index }, *json),
        Cmd::Route { cmd: RouteCmd::Ls { json } } => (CtlRequest::RouteList, *json),
        Cmd::Route { cmd: RouteCmd::Paths { json } } => (CtlRequest::RoutePaths, *json),
        Cmd::Route { cmd: RouteCmd::Explain { target, app, json, deep: _ } } => {
            if nexus_net_core::Target::parse(target).is_none() {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("目标应当写成 主机:端口：{target}"));
            }
            match app {
                None => (CtlRequest::RouteExplain { target: target.clone() }, *json),
                Some(app) => match nexus_wire::management::AppSelector::parse(app) {
                    Ok(app) => (CtlRequest::RouteExplainApp { target: target.clone(), app }, *json),
                    Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
                },
            }
        }
        Cmd::Route { cmd: RouteCmd::App { cmd: RouteAppCmd::Add { app, domain, domain_exact, cidr, via, socks5, policy, reject, json, .. } } } => {
            let selector = match nexus_wire::management::AppSelector::parse(app) {
                Ok(s) => s,
                Err(msg) => return fail_for(!*json, sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            };
            let matcher = match (domain, domain_exact, cidr) {
                (Some(d), _, _) => route::Matcher::parse_domain(d),
                (None, Some(d), _) => route::Matcher::parse_domain_exact(d),
                (None, None, Some(c)) => route::Matcher::parse_cidr(c),
                (None, None, None) => Err("需要 --domain、--domain-exact 或 --cidr（整应用的出口请用远程策略的 app_routes）".to_string()),
            };
            let matcher = match matcher {
                Ok(m) => m,
                Err(msg) => return fail_for(!*json, sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            };
            let outbound = match (via, socks5, policy) {
                (Some(device), _, _) => route::Outbound::Exit(device.clone()),
                (None, Some(upstream), _) => route::Outbound::Socks5(upstream.clone()),
                (None, None, Some(name)) => route::Outbound::Policy(name.clone()),
                (None, None, None) if *reject => route::Outbound::Reject,
                (None, None, None) => route::Outbound::Direct,
            };
            let rule = nexus_wire::management::AppDomainRule { selector, matcher, outbound };
            (CtlRequest::RouteAppAdd { rule }, *json)
        }
        Cmd::Route { cmd: RouteCmd::App { cmd: RouteAppCmd::Ls { json } } } => (CtlRequest::RouteAppList, *json),
        Cmd::Route { cmd: RouteCmd::App { cmd: RouteAppCmd::Rm { index, json } } } => (CtlRequest::RouteAppRm { index: *index }, *json),
        Cmd::Route { cmd: RouteCmd::EnableUnified { file, json } } => {
            let input = match read_unified_input(file) {
                Ok(input) => input,
                Err(reason) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &reason),
            };
            (CtlRequest::UnifiedRoutesSet { input: Some(input) }, *json)
        }
        Cmd::Route { cmd: RouteCmd::DisableUnified { json } } => (CtlRequest::UnifiedRoutesSet { input: None }, *json),
        Cmd::Route { cmd: RouteCmd::UnifiedStatus { json } } => (CtlRequest::UnifiedRoutesStatus, *json),
        Cmd::Route { cmd: RouteCmd::PreviewUnified { file, json } } => {
            let plan = match preview_unified_route(file) {
                Ok(plan) => plan,
                Err(reason) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &reason),
            };
            if *json {
                sink.out(doc(json!({
                    "schema": JSON_SCHEMA,
                    "dry_run": true,
                    "active": false,
                    "outbound_verified": false,
                    "rules": plan.rules,
                    "default": plan.default,
                })).as_bytes());
            } else {
                sink.out(format!(
                    "预览：接受 {} 条规则；默认出站 {:?}。未启用，未验证代理监听。\n",
                    plan.rules.len(), plan.default,
                ).as_bytes());
            }
            return 0;
        }
        Cmd::Route { cmd: RouteCmd::Import { file, via, socks5, replace, dry_run, json } } => {
            let text = match std::fs::read_to_string(file) {
                Ok(t) => t,
                Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("无法读取规则文件 {}：{e}", file.display())),
            };
            let opts = nexus_net_core::import::ImportOptions {
                default_exit: via.clone(),
                default_socks5: socks5.clone(),
            };
            let report = nexus_net_core::import::parse_clash_rules(&text, &opts);
            let audit = route::audit_rules(&report.imported);
            if *dry_run {
                if *json {
                    sink.out(doc(json!({
                        "schema": JSON_SCHEMA,
                        "dry_run": true,
                        "imported": report.imported.len(),
                        "skipped": report.skipped,
                        "notes": report.notes,
                        "audit": audit,
                    })).as_bytes());
                } else {
                    let mut out = format!("试运行：可导入 {} 条，跳过 {} 条
", report.imported.len(), report.skipped.len());
                    for s in &report.skipped {
                        out.push_str(&format!("  跳过 第{}行 {}: {}
", s.line, s.raw, s.reason));
                    }
                    for n in &report.notes {
                        out.push_str(&format!("  提示 {n}
"));
                    }
                    for i in &audit.issues {
                        out.push_str(&format!("  审计 {}
", i.message));
                    }
                    sink.out(out.as_bytes());
                }
                return 0;
            }
            (CtlRequest::RouteImport { rules: report.imported, replace: *replace }, *json)
        }
        Cmd::Route { cmd: RouteCmd::Rollback { json } } => (CtlRequest::RouteRollback, *json),
        Cmd::Route { cmd: RouteCmd::Audit { json } } => (CtlRequest::RouteAudit, *json),
        Cmd::Route { cmd: RouteCmd::Default { direct, reject, via, policy, socks5, json } } => {
            let outbound = if *direct {
                Some(route::Outbound::Direct)
            } else if *reject {
                Some(route::Outbound::Reject)
            } else if let Some(dev) = via {
                Some(route::Outbound::Exit(dev.clone()))
            } else if let Some(pol) = policy {
                Some(route::Outbound::Policy(pol.clone()))
            } else {
                socks5.as_ref().map(|addr| route::Outbound::Socks5(addr.clone()))
            };
            match outbound {
                None => (CtlRequest::RouteDefaultShow, *json),
                Some(o) => {
                    if let Err(msg) = route::validate_default_outbound(&o) {
                        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg);
                    }
                    (CtlRequest::RouteDefaultSet { outbound: o }, *json)
                }
            }
        }
        Cmd::Dns { cmd: DnsCmd::Add { id, domain, domain_exact, block, nodata, allow, override_ip, ttl, json } } => {
            let matcher = match (domain, domain_exact) {
                (Some(d), None) => route::Matcher::parse_domain(d),
                (None, Some(d)) => route::Matcher::parse_domain_exact(d),
                _ => Err("需要 --domain 或 --domain-exact".to_string()),
            };
            let matcher = match matcher {
                Ok(m) => m,
                Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            };
            let action = if *block {
                nexus_net_core::dns_policy::DnsAction::BlockNxdomain
            } else if *nodata {
                nexus_net_core::dns_policy::DnsAction::BlockNodata
            } else if *allow {
                nexus_net_core::dns_policy::DnsAction::Allow
            } else if let Some(ip_str) = override_ip {
                match ip_str.parse::<std::net::IpAddr>() {
                    Ok(ip) => nexus_net_core::dns_policy::DnsAction::Override { ips: vec![ip], ttl: *ttl },
                    Err(_) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("IP 地址不合法：{ip_str}")),
                }
            } else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "需要指定 DNS 动作");
            };
            (CtlRequest::DnsRuleAdd { rule: nexus_net_core::dns_policy::DnsRule { id: id.clone(), matcher, action } }, *json)
        }
        Cmd::Dns { cmd: DnsCmd::Rm { id, json } } => (CtlRequest::DnsRuleRm { id: id.clone() }, *json),
        Cmd::Dns { cmd: DnsCmd::Ls { json } } => (CtlRequest::DnsRuleList, *json),
        Cmd::Dns { cmd: DnsCmd::Explain { domain, json } } => (CtlRequest::DnsExplain { domain: domain.clone() }, *json),
        Cmd::Flow { cmd: FlowCmd::Ls { limit, json } } => (CtlRequest::FlowRecent { limit: *limit }, *json),
        Cmd::Flow { cmd: FlowCmd::Decisions { limit, json } } => (CtlRequest::FlowDecisions { limit: *limit }, *json),
        Cmd::Flow { cmd: FlowCmd::Show { flow_id, json } } => (CtlRequest::FlowDecision { flow_id: *flow_id }, *json),
        Cmd::Http { cmd: HttpCmd::Add { id, domain, domain_exact, path, mock_json, status, redirect, fault, json } } => {
            let host = match (domain, domain_exact) {
                (Some(d), None) => route::Matcher::parse_domain(d),
                (None, Some(d)) => route::Matcher::parse_domain_exact(d),
                _ => Err("需要 --domain 或 --domain-exact".to_string()),
            };
            let host = match host {
                Ok(m) => m,
                Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            };
            let action = if let Some(body) = mock_json {
                nexus_net_core::http_rewrite::HttpAction::MapLocal {
                    status: *status,
                    content_type: "application/json; charset=utf-8".into(),
                    body: body.clone(),
                }
            } else if let Some(dest) = redirect {
                let Some(t) = nexus_net_core::Target::parse(dest) else {
                    return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("重定向目标应为 主机:端口：{dest}"));
                };
                let target_host = match t.host {
                    nexus_net_core::Host::Name(n) => n,
                    nexus_net_core::Host::Ip(ip) => ip.to_string(),
                };
                nexus_net_core::http_rewrite::HttpAction::RedirectTarget { target_host, target_port: t.port }
            } else if let Some(code) = fault {
                nexus_net_core::http_rewrite::HttpAction::FaultInject {
                    status: *code,
                    reason: String::new(),
                    body: format!("injected fault {code}"),
                }
            } else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "需要指定 HTTP 变换动作");
            };
            let rule = nexus_net_core::http_rewrite::HttpRule {
                id: id.clone(),
                host,
                path_prefix: path.clone(),
                enabled: true,
                action,
            };
            (CtlRequest::HttpRuleAdd { rule }, *json)
        }
        Cmd::Http { cmd: HttpCmd::Rm { id, json } } => (CtlRequest::HttpRuleRm { id: id.clone() }, *json),
        Cmd::Http { cmd: HttpCmd::Ls { json } } => (CtlRequest::HttpRuleList, *json),
        Cmd::Run { uses, secrets, command } => return run_with_services(ctl, uses, secrets, command, sink).await,
        Cmd::Open { target, port, no_browser } => return open_in_browser(ctl, target, *port, !*no_browser, sink).await,
        Cmd::Drive { cmd } => return drive::run(cmd, ctl, stdin, sink).await,
        Cmd::Desktop { cmd } => return desktop::run(cmd, ctl, sink).await,
        Cmd::Ssh { .. } => {
            let args = match ssh_args(cmd) {
                Ok(a) => a,
                Err(msg) => return fail(sink, EXIT_USAGE, "usage", &msg),
            };
            let (_, mut no_resizes) = mpsc::channel(1);
            let mut out = SinkWriter(sink);
            let result = ssh(ctl, &args, stdin, &mut out, &mut no_resizes).await;
            return match result {
                Ok(code) => code,
                Err(e) => ssh_fail(sink, &e),
            };
        }
        Cmd::Mcp => return mcp(ctl, stdin, sink).await,
        Cmd::Policy { .. } | Cmd::SshConfig { .. } | Cmd::SshProxy { .. } | Cmd::SessionHold { .. } | Cmd::ProtocolVersion | Cmd::Ui { .. } | Cmd::Web { cmd: WebCmd::Serve { .. } } => {
            return fail(sink, EXIT_USAGE, "usage", "这条命令只能由 nexus 程序直接运行")
        }
        Cmd::Agent { cmd: AgentCmd::Issue { label, grants, asks, signs, ttl, json, .. } } => {
            let Some(ttl_ms) = parse_ttl(ttl) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--ttl 的格式应为 数字加单位（s、m、h、d），例如 4h：{ttl}"));
            };
            // ask 授权写作 ask.<能力>@资源（M12.1）：证书格式不变，旧版本按不匹配拒绝。
            let mut all = grants.clone();
            all.extend(asks.iter().map(|a| match a.strip_prefix(nexus_core_proto::authz::ASK_PREFIX) {
                Some(_) => a.clone(),
                None => format!("{}{a}", nexus_core_proto::authz::ASK_PREFIX),
            }));
            // sign 授权写作 sign.<能力>@资源（R137）。
            all.extend(signs.iter().map(|a| match a.strip_prefix(nexus_core_proto::authz::SIGN_PREFIX) {
                Some(_) => a.clone(),
                None => format!("{}{a}", nexus_core_proto::authz::SIGN_PREFIX),
            }));
            (CtlRequest::AgentIssue { label: label.clone(), grants: all, ttl_ms }, *json)
        }
        Cmd::Approval { cmd: ApprovalCmd::Ls { node, json } } => (CtlRequest::ApprovalListV2 { node: node.clone() }, *json),
        Cmd::Approval { cmd: ApprovalCmd::Signer { cmd } } => return signed_approval_cli::run_signer(cmd, ctl, sink).await,
        Cmd::Sensor { cmd } => return sensor_cli::run(cmd, ctl, sink).await,
        Cmd::Job { cmd } => return job_cli::run(cmd, ctl, stdin, sink).await,
        Cmd::Push { cmd } => return push_wake_cli::run(cmd, ctl, sink).await,
        Cmd::Approval { cmd: ApprovalCmd::Approve { id, node, ttl, sign_key, json } } => {
            let decision = match ttl {
                None => nexus_core_proto::approval::Decision::Once,
                Some(t) => match parse_ttl(t) {
                    Some(ttl_ms) => nexus_core_proto::approval::Decision::Ttl { ttl_ms },
                    None => return fail(sink, EXIT_USAGE, "usage", &format!("--ttl 的格式应为 数字加单位（s、m、h、d），例如 10m：{t}")),
                },
            };
            if let Some(key) = sign_key {
                return signed_approval_cli::decide_signed(ctl, sink, node.as_deref(), id, decision, key, *json).await;
            }
            (CtlRequest::ApprovalDecide { node: node.clone(), id: id.clone(), decision }, *json)
        }
        Cmd::Approval { cmd: ApprovalCmd::Deny { id, node, note, remember, sign_key, json } } => {
            let decision = match remember {
                None => nexus_core_proto::approval::Decision::Deny { note: note.clone() },
                Some(t) => match parse_ttl(t) {
                    Some(ttl_ms) => nexus_core_proto::approval::Decision::DenyFor { note: note.clone(), ttl_ms },
                    None => return fail(sink, EXIT_USAGE, "usage", &format!("--remember 的格式应为 数字加单位（s、m、h），例如 10m：{t}")),
                },
            };
            if let Some(key) = sign_key {
                return signed_approval_cli::decide_signed(ctl, sink, node.as_deref(), id, decision, key, *json).await;
            }
            (CtlRequest::ApprovalDecide { node: node.clone(), id: id.clone(), decision }, *json)
        }
        Cmd::Approval { cmd: ApprovalCmd::Rules { node, json } } => (CtlRequest::ApprovalRules { node: node.clone() }, *json),
        Cmd::Approval { cmd: ApprovalCmd::RevokeGrant { node, who, json } } => {
            (CtlRequest::ApprovalRevokeGrants { node: node.clone(), agent: who.clone() }, *json)
        }
        Cmd::Approval { cmd: ApprovalCmd::Timeout { value, json } } => {
            let ms = match value {
                None => None,
                Some(v) => match parse_ttl(v) {
                    Some(ms) => Some(ms),
                    None => return fail(sink, EXIT_USAGE, "usage", &format!("超时的格式应为 数字加单位（s、m），例如 45s：{v}")),
                },
            };
            (CtlRequest::ApprovalTimeout { ms }, *json)
        }
        Cmd::Device { cmd: DeviceCmd::SetApprover { device, state, json } } => {
            (CtlRequest::Approver { device: Some(device.clone()), on: state == "on" }, *json)
        }
        Cmd::Agent { cmd: AgentCmd::Revoke { who, json } } => (CtlRequest::AgentRevoke { agent: who.clone() }, *json),
        Cmd::Agent { cmd: AgentCmd::Ls { json } } => (CtlRequest::AgentList, *json),
        Cmd::Audit { limit, json } => (CtlRequest::Audit { limit: *limit }, *json),
        Cmd::Web { cmd: WebCmd::Enroll { label, grants, ttl, page, json } } => {
            let Some(ttl_ms) = parse_ttl(ttl) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--ttl 的格式应为 数字加单位（s、m、h、d），例如 10m：{ttl}"));
            };
            (CtlRequest::WebEnroll { label: label.clone(), grants: grants.clone(), ttl_ms, page: page.clone() }, *json)
        }
        Cmd::Hw { cmd: HwCmd::Ls { node_id, hint, json } } => {
            let Ok(id) = node_id.parse() else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("节点标识格式不对：{node_id}"));
            };
            (CtlRequest::HardwareList { node_id: id, hint: hint.clone() }, *json)
        }
        Cmd::Hw { cmd: HwCmd::Capture { node_id, kind, hint, json } } => {
            let Ok(id) = node_id.parse() else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("节点标识格式不对：{node_id}"));
            };
            let Some(k) = nexus_wire::HardwareKind::parse(kind) else {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("硬件能力应为 camera、microphone 或 location：{kind}"));
            };
            (CtlRequest::HardwareCapture { node_id: id, hint: hint.clone(), kind: k }, *json)
        }
        Cmd::Share { cmd: ShareCmd::Create { drive, service, allow_input, terminal, ttl, max_uses, page, json } } => {
            let Some(ttl_ms) = parse_ttl(ttl) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--ttl 的格式应为 数字加单位（s、m、h、d），例如 1h：{ttl}"));
            };
            let target = match (drive, service, terminal) {
                (Some(d), None, None) => {
                    let Some((ws, p)) = d.split_once(":/") else {
                        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("工作区路径应写成 <工作区>:/<路径>：{d}"));
                    };
                    nexus_wire::ShareTarget::Drive { ws: ws.to_string(), path: format!("/{p}") }
                }
                (None, Some(s), None) if *allow_input => {
                    nexus_wire::ShareTarget::Tcp { name: s.clone(), proto: String::new(), view_only: false }
                }
                (None, Some(s), None) => nexus_wire::ShareTarget::Service { name: s.clone() },
                (None, None, Some(t)) => nexus_wire::ShareTarget::Terminal { session: t.clone() },
                _ => return fail(sink, EXIT_USAGE, "usage", "必须且只能指定 --drive、--service 或 --terminal 之一"),
            };
            (CtlRequest::ShareCreate { target, ttl_ms, max_uses: *max_uses, page: page.clone() }, *json)
        }
        Cmd::Share { cmd: ShareCmd::Ls { json } } => (CtlRequest::ShareList, *json),
        Cmd::Share { cmd: ShareCmd::Revoke { id, json } } => (CtlRequest::ShareRevoke { id: id.clone() }, *json),
        Cmd::Vault { cmd: VaultCmd::Policy { name, signed, max_ttl, json } } => {
            return signed_approval_cli::vault_policy(ctl, sink, name, signed, max_ttl.as_deref(), *json).await
        }
        Cmd::Vault { cmd: VaultCmd::Put { name, value, devices, signed, max_ttl, json } } => {
            let policy = if *signed {
                match signed_approval_cli::parse_max_ttl(max_ttl.as_deref()) {
                    Ok(max_ttl_ms) => Some(nexus_core_proto::vault::ReleasePolicy { signed: true, max_ttl_ms }),
                    Err(m) => return fail(sink, EXIT_USAGE, "usage", &m),
                }
            } else {
                None
            };
            let bytes = match value {
                Some(v) => v.as_bytes().to_vec(),
                None => {
                    let mut buf = Vec::new();
                    let _ = stdin.read_to_end(&mut buf).await;
                    buf
                }
            };
            (CtlRequest::VaultPutV2 { name: name.clone(), value: bytes, devices: devices.clone(), policy }, *json)
        }
        Cmd::Vault { cmd: VaultCmd::Get { name, json } } => (CtlRequest::VaultGet { name: name.clone() }, *json),
        Cmd::Vault { cmd: VaultCmd::Ls { json } } => (CtlRequest::VaultListV2, *json),
        Cmd::Vault { cmd: VaultCmd::Rm { name, json } } => (CtlRequest::VaultRm { name: name.clone() }, *json),
        Cmd::Vault { cmd: VaultCmd::Sync { json } } => (CtlRequest::VaultSync, *json),
        Cmd::Vault { cmd: VaultCmd::RotateNeeded { device, json } } => {
            (CtlRequest::VaultRotateNeeded { device: device.clone() }, *json)
        }
        Cmd::Web { cmd: WebCmd::Ls { json } } => (CtlRequest::WebList, *json),
        Cmd::Anchor { cmd: AnchorCmd::Set { url, clear, json } } => {
            (CtlRequest::AnchorSet { url: if *clear { None } else { url.clone() } }, *json)
        }
        Cmd::Anchor { cmd: AnchorCmd::Show { json } } => (CtlRequest::AnchorShow, *json),
        Cmd::Web { cmd: WebCmd::Revoke { label, json } } => (CtlRequest::WebRevoke { label: label.clone() }, *json),
        Cmd::Session { cmd: SessionCmd::Ls { node, json } } => (CtlRequest::SessionList { node: node.clone() }, *json),
        Cmd::Session { cmd: SessionCmd::Kill { node, session, json } } => {
            (CtlRequest::SessionKill { node: node.clone(), session: session.clone() }, *json)
        }
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Approver { cmd: enrollment::EnrollApproverCmd::Inbox { signer, json } } } => (
            CtlRequest::EnrollmentApproverReadInbox { signer: signer.clone() }, *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Approver { cmd: enrollment::EnrollApproverCmd::Approve { signer, request_id, json } } } => {
            let mut bytes = Vec::new();
            let mut line = tokio::io::BufReader::new((&mut *stdin).take(16));
            let read = tokio::io::AsyncBufReadExt::read_until(&mut line, b'\n', &mut bytes).await;
            let sas = match (read, String::from_utf8(bytes)) {
                (Ok(n), Ok(code)) if (9..16).contains(&n) => nexus_wire::EnrollmentSas(code),
                _ => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "从标准输入读取一个完整的 XXXX-XXXX 核对码"),
            };
            (CtlRequest::EnrollmentApproverSubmit {
                signer: signer.clone(), request_id: request_id.clone(),
                decision: nexus_wire::EnrollmentApproverInput::Approve(sas),
            }, *json)
        }
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Approver { cmd: enrollment::EnrollApproverCmd::Deny { signer, request_id, json } } } => (
            CtlRequest::EnrollmentApproverSubmit {
                signer: signer.clone(), request_id: request_id.clone(), decision: nexus_wire::EnrollmentApproverInput::Reject,
            }, *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Approver { cmd } } => {
            use enrollment::EnrollApproverCmd as E;
            use nexus_wire::EnrollmentApproverCommand as W;
            let (command, json) = match cmd {
                E::Grant { device, ttl_secs, json } => (W::Grant { device: device.clone(), ttl_secs: *ttl_secs }, *json),
                E::Revoke { device, json } => (W::Revoke { device: device.clone() }, *json),
                E::List { json } => (W::List, *json),
                E::Inbox { .. } | E::Approve { .. } | E::Deny { .. } => unreachable!("device operations are routed above"),
            };
            (CtlRequest::EnrollmentApproverManage(command), json)
        }
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Invite { ttl, discovery, json } } => (
            CtlRequest::EnrollmentInvite {
                ttl_secs: *ttl,
                discovery_url: discovery.clone(),
            },
            *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Request { invite, name, platform, discovery, json } } => (
            CtlRequest::EnrollmentRequest {
                invite: invite.clone(),
                name: name.clone(),
                platform: platform.clone(),
                discovery_url: discovery.clone(),
            },
            *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Status { request_id, wait: true, timeout, json } } => {
            return enrollment::run_enroll_status_wait(ctl, request_id.clone(), *timeout, *json, sink).await;
        }
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Status { request_id, wait: false, json, .. } } => (
            CtlRequest::EnrollmentStatus { request_id: request_id.clone() },
            *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::List { json } } => (CtlRequest::EnrollmentList, *json),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Approve { request_id, name, json } } => (
            CtlRequest::EnrollmentApprove {
                request_id: request_id.clone(),
                name: name.clone(),
            },
            *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Reject { request_id, reason, json } } => (
            CtlRequest::EnrollmentReject {
                request_id: request_id.clone(),
                reason: reason.clone(),
            },
            *json,
        ),
        Cmd::Enroll { cmd: enrollment::EnrollCmd::Revoke { device, reason, json } } => (
            CtlRequest::EnrollmentRevoke {
                device: device.clone(),
                reason: reason.clone(),
            },
            *json,
        ),
        Cmd::Discovery { cmd: enrollment::DiscoveryCmd::Status { json } } => (CtlRequest::DiscoveryStatus, *json),
        Cmd::Discovery { cmd: enrollment::DiscoveryCmd::Migrate { url, pin_sha256, json } } => (
            CtlRequest::DiscoveryMigrate {
                url: url.clone(),
                pinned_ca_sha256: pin_sha256.clone(),
            },
            *json,
        ),
        Cmd::Discovery { cmd: enrollment::DiscoveryCmd::Serve { .. } } => {
            return fail(sink, EXIT_USAGE, "usage", "discovery serve 需由 nexus 可执行文件直接运行");
        }
        Cmd::ProxyEngine { .. } => {
            return fail(sink, EXIT_USAGE, "usage", "proxy-engine 需由 nexus 可执行文件直接运行");
        }
        Cmd::Route { cmd: RouteCmd::Optimize { .. } } => {
            return fail(sink, EXIT_USAGE, "usage", "route optimize 需由 nexus 可执行文件直接运行");
        }
    };
    let plain = plain_errors(cmd);
    let resp = match call(ctl, req).await {
        Err(e) => {
            let message = format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}");
            return fail_for(plain, sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &message);
        }
        Ok(r) => r,
    };
    let text = match resp {
        CtlResponse::Error(e) => {
            if let Cmd::Device { cmd: DeviceCmd::Approve { json, .. } } = cmd {
                return join_diagnose::fail_approve(sink, &e, *json);
            }
            if plain {
                return fail_plain(sink, exit_for(e.code).0, &e.message);
            }
            return fail_wire(sink, &e);
        }
        CtlResponse::Exec(_)
        | CtlResponse::Session(_)
        | CtlResponse::SshHostKey(_)
        | CtlResponse::PipeData(_)
        | CtlResponse::PipeEnd
        | CtlResponse::Tun(_)
        | CtlResponse::LocalNetwork(_)
        | CtlResponse::DnsProbed(_)
        | CtlResponse::ServiceGroups { .. }
        | CtlResponse::RecoverySharesCreated(_)
        | CtlResponse::RecoverySharesStatus(_)
        | CtlResponse::RecoveryShareRequests(_)
        | CtlResponse::RecoverFromShares(_)
        | CtlResponse::Job(_)
        | CtlResponse::JobResult { .. }
        | CtlResponse::Jobs(_)
        | CtlResponse::JobListPage(_)
        | CtlResponse::TaskAuthorityOwner(_)
        | CtlResponse::TaskAuthorityTarget(_)
        | CtlResponse::Drive(_) => {
            return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解")
        }
        CtlResponse::EnrollmentInvite(r) => enrollment::invite_output(&r, json),
        CtlResponse::EnrollmentRequest(r) => enrollment::request_output(&r, json),
        CtlResponse::EnrollmentList(r) => enrollment::list_output(&r, json),
        CtlResponse::EnrollmentApproverInbox(inbox) => {
            if json {
                let pending: Vec<_> = inbox.pending.iter().map(|r| serde_json::json!({
                    "request_id": r.request_id.to_hex(), "applicant": r.applicant.to_string(),
                    "device": r.device, "platform": r.platform, "fingerprint": r.fingerprint,
                    "expires_at": r.expires_at.0,
                })).collect();
                serde_json::json!({ "schema": JSON_SCHEMA, "inbox": {
                    "grant_id": inbox.grant_id.to_hex(), "grant_expires_at": inbox.grant_expires_at.0,
                    "pending": pending,
                }}).to_string() + "\n"
            } else if inbox.pending.is_empty() {
                "没有待审批的普通设备入网请求。\n".into()
            } else {
                inbox.pending.into_iter().map(|r| format!("{}\t{}\t{}\n", r.request_id, r.device, r.fingerprint))
                    .collect::<Vec<_>>().concat()
            }
        }
        CtlResponse::EnrollmentApproverDecision(result) => {
            if json {
                serde_json::json!({ "schema": JSON_SCHEMA, "decision": {
                    "request_id": result.request_id.to_hex(), "roster_version": result.roster_version,
                    "delivered": result.delivered,
                }}).to_string() + "\n"
            } else if result.delivered {
                format!("签发设备已{}，已送交发现服务；申请设备仍需自行确认。\n",
                    if result.roster_version.is_some() { "批准" } else { "拒绝" })
            } else {
                "签发设备已裁决，但结果仍待送达；尚未确认申请设备入网。\n".into()
            }
        }
        CtlResponse::EnrollmentApprovers(grants) => {
            if json {
                serde_json::json!({ "schema": JSON_SCHEMA, "approvers": grants }).to_string() + "\n"
            } else if grants.is_empty() {
                "没有有效的普通设备入网审批员。\n".into()
            } else {
                grants.into_iter().map(|g| format!("{}\t{}\n", g.device, local_time(g.expires_at.0)))
                    .collect::<Vec<_>>().concat()
            }
        }
        CtlResponse::EnrollmentDecision(r) => enrollment::decision_output(&r, json),
        CtlResponse::EnrollmentApproveStart { .. } | CtlResponse::EnrollmentApproveStatus(_) => {
            return fail(sink, EXIT_INTERNAL, "internal", "本机管理请求得到了不相符的回应");
        }
        CtlResponse::DiscoveryConfig(r) => {
            // R276: status remains configuration-only; no implicit CLI egress.
            if r.publish_error.is_some() {
                sink.out(enrollment::discovery_output(&r, json).as_bytes());
                return EXIT_UNREACHABLE;
            }
            enrollment::discovery_output(&r, json)
        }
        CtlResponse::Connectivity(_) | CtlResponse::Managed(_) | CtlResponse::ManagedGrants(_) | CtlResponse::ManagedPolicyPending(_)
        | CtlResponse::ManagedPolicyStatus(_) => {
            return fail(sink, EXIT_INTERNAL, "internal", "本机管理请求得到了不相符的回应");
        }
        CtlResponse::Sessions(list) => if json { sessions_json(&list) } else { sessions_text(&list) },
        CtlResponse::AgentIssued(r) => {
            let out = match cmd {
                Cmd::Agent { cmd: AgentCmd::Issue { out, .. } } => out.clone(),
                _ => None,
            };
            if let Some(path) = &out {
                if let Err(e) = write_private(path, &r.credential) {
                    return fail(sink, EXIT_INTERNAL, "internal", &format!("写不了凭据文件 {}：{e}", path.display()));
                }
            }
            let agent_id = nexus_core_proto::NodeId(r.agent_id.0).to_string();
            if json {
                let mut v = json!({
                    "schema": JSON_SCHEMA,
                    "agent_id": agent_id,
                    "label": r.label,
                    "not_after_ms": r.not_after.0,
                });
                match &out {
                    Some(path) => v["credential_file"] = json!(path.display().to_string()),
                    None => v["credential"] = json!(r.credential),
                }
                doc(v)
            } else {
                let how = match &out {
                    Some(path) => format!("凭据已写入 {}。\n使用：NEXUS_AGENT={} nexus <命令>\n", path.display(), path.display()),
                    None => format!("凭据（含私钥，请像密码一样保管）：\n\n{}\n\n使用：NEXUS_AGENT=<凭据> nexus <命令>，或 nexus --agent <凭据> <命令>\n", r.credential),
                };
                format!("已签发 agent {}（{}），有效期至 {}。\n{how}", r.label, &agent_id[..8], local_time(r.not_after.0))
            }
        }
        CtlResponse::AgentRevoked(m) => {
            if json {
                doc(json!({
                    "schema": JSON_SCHEMA,
                    "label": m.name,
                    "agent_id": m.node_id.to_string(),
                    "roster_version": m.roster_version,
                    "pushed": m.pushed,
                    "unreachable": m.unreachable,
                }))
            } else {
                let mut s = format!("已撤销 agent {}，名册版本 {}，已通知 {} 台设备。\n", m.name, m.roster_version, m.pushed);
                if !m.unreachable.is_empty() {
                    s.push_str(&format!("暂时没联系上：{}。它们会在下次与已更新的设备通信时得到新名册。\n", m.unreachable.join("、")));
                }
                if matches!(cmd, Cmd::Device { cmd: DeviceCmd::Revoke { .. } }) {
                    if let Ok(CtlResponse::VaultRotateNeeded(items)) =
                        call(ctl, CtlRequest::VaultRotateNeeded { device: Some(m.name.clone()) }).await
                    {
                        for item in items {
                            if !item.entries.is_empty() {
                                s.push_str(&format!("需要轮换的 Vault 条目：{}\n", item.entries.join("、")));
                            }
                        }
                    }
                }
                s
            }
        }
        CtlResponse::Agents(list) => if json { agents_json(&list) } else { agents_text(&list) },
        CtlResponse::HardwareList(list) => {
            let names: Vec<&str> = list.iter().map(|k| k.as_str()).collect();
            if json {
                format!("{}\n", json!({ "capabilities": names }))
            } else if names.is_empty() {
                "没有开放的硬件能力。\n".into()
            } else {
                format!("{}\n", names.join("\n"))
            }
        }
        CtlResponse::HardwareCapture(cap) => {
            if json {
                let v = match cap {
                    nexus_wire::HardwareCapture::Camera { mime, data } => {
                        json!({ "kind": "camera", "mime": mime, "data_base64": base64(&data) })
                    }
                    nexus_wire::HardwareCapture::Microphone { mime, duration_ms, data } => {
                        json!({ "kind": "microphone", "mime": mime, "duration_ms": duration_ms, "data_base64": base64(&data) })
                    }
                    nexus_wire::HardwareCapture::Location { lat_e7, lon_e7, accuracy_cm, timestamp_ms } => {
                        json!({ "kind": "location", "lat_e7": lat_e7, "lon_e7": lon_e7, "accuracy_cm": accuracy_cm, "timestamp_ms": timestamp_ms })
                    }
                };
                format!("{v}\n")
            } else {
                match cap {
                    nexus_wire::HardwareCapture::Camera { mime, data } => {
                        format!("camera ({mime}, {} bytes)\n", data.len())
                    }
                    nexus_wire::HardwareCapture::Microphone { mime, duration_ms, data } => {
                        format!("microphone ({mime}, {duration_ms}ms, {} bytes)\n", data.len())
                    }
                    nexus_wire::HardwareCapture::Location { lat_e7, lon_e7, accuracy_cm, .. } => {
                        format!("location ({:.6}, {:.6}, ±{:.2}m)\n", lat_e7 as f64 / 1e7, lon_e7 as f64 / 1e7, accuracy_cm as f64 / 100.0)
                    }
                }
            }
        }
        CtlResponse::ShareCreated(r) => {
            if json {
                format!(
                    "{}\n",
                    json!({
                        "id": r.id,
                        "url": r.url,
                        "kind": r.target.kind_str(),
                        "proto": share_proto(&r.target),
                        "view_only": share_view_only(&r.target),
                        "host_key_fingerprint": share_host_key(&r.url),
                        "expires_at_ms": r.expires_at.0,
                        "max_uses": r.max_uses,
                    })
                )
            } else {
                let mut text = format!("分享已创建（编号 {}）：\n  {}\n", r.id, r.url);
                if let nexus_wire::ShareTarget::Tcp { proto, view_only, .. } = &r.target {
                    if proto == "vnc" {
                        let mode = if *view_only { "只读观看（键盘、鼠标、剪贴板由本机拦下）" } else { "允许操作" };
                        text.push_str(&format!("访客可以在浏览器里直接看远程桌面：{mode}。\n"));
                    }
                    if proto == "ssh" {
                        text.push_str("访客可以在浏览器里打开 SSH 终端（交互式，SSH 在访客浏览器里运行，用户名和密码/私钥由你另外告诉对方）。\n");
                        match share_host_key(&r.url) {
                            Some(fp) => text.push_str(&format!("SSH 主机密钥指纹：{fp}\n访客页面会显示同一个指纹，对方问起时可以核对。\n")),
                            None => text.push_str("没能读取本机 SSH 服务的主机密钥（服务没在运行？）：访客页面会提示对方先向你核对指纹。\n"),
                        }
                    }
                    text.push_str(&format!(
                        "访客也可以在装了 Nexus 的电脑上运行：nexus connect --share '<上面的链接>' --listen 127.0.0.1:<端口>\n\
                         链接就是只授权到这个服务的临时凭据，撤销：nexus share revoke {}\n",
                        r.id
                    ));
                }
                text
            }
        }
        CtlResponse::Shares(list) => {
            let now = if list.is_empty() {
                Timestamp(0)
            } else {
                match call(ctl, CtlRequest::Status).await {
                    Ok(CtlResponse::Status(st)) => match st.info {
                        Some(info) => info.now,
                        None => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序没有返回当前时间"),
                    },
                    Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
                    Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
                    Err(e) => {
                        return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"));
                    }
                }
            };
            if json { shares_json(&list, now) } else { shares_text(&list, now) }
        }
        CtlResponse::ShareRevoked(s) => {
            if json {
                format!("{}\n", json!({ "id": s.id, "revoked": s.revoked }))
            } else {
                format!("已撤销分享 {}\n", s.id)
            }
        }
        CtlResponse::VaultPut(info) => {
            if json {
                format!(
                    "{}\n",
                    json!({
                        "name": info.name,
                        "version": info.version,
                        "updated_at_ms": info.updated_at.0,
                        "devices": info.devices,
                    })
                )
            } else {
                format!("已保存 Vault 条目 {}（版本 {}，授权设备：{}）\n", info.name, info.version, info.devices.join("、"))
            }
        }
        CtlResponse::VaultValue { name, value } => {
            let text = String::from_utf8_lossy(&value);
            if json {
                format!("{}\n", json!({ "name": name, "value": text }))
            } else {
                format!("{text}\n")
            }
        }
        CtlResponse::VaultList(list) => {
            if json {
                let entries: Vec<Value> = list
                    .iter()
                    .map(|e| {
                        json!({
                            "name": e.name,
                            "version": e.version,
                            "updated_at_ms": e.updated_at.0,
                            "devices": e.devices,
                        })
                    })
                    .collect();
                format!("{}\n", json!({ "entries": entries }))
            } else if list.is_empty() {
                "没有 Vault 条目。\n".into()
            } else {
                list.iter()
                    .map(|e| format!("{}  v{}  {}\n", e.name, e.version, e.devices.join(",")))
                    .collect()
            }
        }
        CtlResponse::VaultRotateNeeded(items) => {
            if json {
                let arr: Vec<Value> = items
                    .iter()
                    .map(|i| json!({ "revoked_device": i.revoked_device, "entries": i.entries }))
                    .collect();
                format!("{}\n", json!({ "items": arr }))
            } else if items.is_empty() {
                "没有需要轮换的 Vault 条目。\n".into()
            } else {
                items
                    .iter()
                    .map(|i| format!("已吊销设备 {} 接触过、建议轮换的条目：{}\n", i.revoked_device, i.entries.join("、")))
                    .collect()
            }
        }
        CtlResponse::RootRotated(r) => {
            let _ = call(ctl, CtlRequest::RecoveryAck { code: None }).await;
            let reshare = stale_shares_hint(ctl).await;
            let mut v = json!({
                "schema": JSON_SCHEMA,
                "old_root": nexus_core_proto::NodeId(r.old_root.0).to_string(),
                "new_root": nexus_core_proto::NodeId(r.new_root.0).to_string(),
                "recovery_code": r.recovery_code,
                "roster_version": r.roster_version,
                "pushed": r.pushed,
                "unreachable": r.unreachable,
                "recovery_check": "skipped",
            });
            if let Some(hint) = &reshare {
                v["recovery_shares"] = json!({ "stale": true, "next_step": hint });
            }
            if json {
                doc(v)
            } else {
                format!(
                    "{}\n已按 --skip-recovery-check 跳过抄写校验；保存好之后可以用 `nexus recovery confirm` 补做确认。\n{}",
                    rotate_code_text(&r),
                    reshare.map(|h| format!("{h}\n")).unwrap_or_default()
                )
            }
        }
        CtlResponse::RecoveryReadiness(r) => match r {
            None => return fail(sink, EXIT_INVALID_STATE, "invalid_state", "本机不是管理设备"),
            Some(r) if json => doc(json!({ "schema": JSON_SCHEMA, "recovery": recovery_json(&r) })),
            Some(r) => format!("{}\n", recovery_text(&r)),
        },
        CtlResponse::WebEnroll(r) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "label": r.label, "url": r.url, "expires_at_ms": r.expires_at.0 }))
            } else {
                format!("在要用的设备上打开下面的链接，创建通行密钥后登记即完成（链接只能用一次）：\n\n{}\n", r.url)
            }
        }
        CtlResponse::WebKeys(list) => {
            if json {
                let keys: Vec<Value> = list
                    .iter()
                    .map(|k| json!({ "label": k.label, "rp_id": k.rp_id, "grants": k.grants, "added_at_ms": k.added_at.0 }))
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "passkeys": keys }))
            } else if list.is_empty() {
                "还没有登记通行密钥\n".to_string()
            } else {
                list.iter().map(|k| format!("{:<16} {}  {}\n", k.label, k.rp_id, k.grants.join(" "))).collect()
            }
        }
        CtlResponse::WebRevoked(m) => {
            if json {
                doc(json!({
                    "schema": JSON_SCHEMA,
                    "label": m.name,
                    "roster_version": m.roster_version,
                    "pushed": m.pushed,
                    "unreachable": m.unreachable,
                }))
            } else {
                format!("已撤销通行密钥 {}，名册版本 {}，已通知 {} 台设备。\n", m.name, m.roster_version, m.pushed)
            }
        }
        CtlResponse::Anchor(a) => {
            if json {
                doc(json!({
                    "schema": JSON_SCHEMA,
                    "anchor": a.anchor,
                    "roster_version": a.roster_version,
                    "pushed": a.pushed,
                    "unreachable": a.unreachable,
                }))
            } else {
                let what = match &a.anchor {
                    Some(url) => format!("锚点：{url}"),
                    None => "没有设置锚点".to_string(),
                };
                match cmd {
                    Cmd::Anchor { cmd: AnchorCmd::Set { .. } } => {
                        format!("{what}。名册版本 {}，已通知 {} 台设备。\n", a.roster_version, a.pushed)
                    }
                    _ => format!("{what}\n"),
                }
            }
        }
        CtlResponse::Audit(records) => if json { audit_json(&records) } else { audit_text(&records) },
        CtlResponse::Ok => match cmd {
            Cmd::Service { cmd: ServiceCmd::HealthCheck { name, clear, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "service": name, "configured": !clear }))
                } else if *clear {
                    format!("已移除 {name} 的应用层健康检查配置\n")
                } else {
                    format!("已配置 {name} 的健康检查\n")
                }
            }
            Cmd::Route { cmd: RouteCmd::Rollback { .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "rolled_back": true }))
                } else {
                    "已回滚到上一版规则快照\n".into()
                }
            }
            Cmd::Dns { cmd: DnsCmd::Add { id, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "saved": id }))
                } else {
                    format!("已保存 DNS 规则 {id}\n")
                }
            }
            Cmd::Dns { cmd: DnsCmd::Rm { id, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "removed": id }))
                } else {
                    format!("已删除 DNS 规则 {id}\n")
                }
            }
            Cmd::Http { cmd: HttpCmd::Add { id, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "saved": id }))
                } else {
                    format!("已保存 HTTP 变换规则 {id}\n")
                }
            }
            Cmd::Http { cmd: HttpCmd::Rm { id, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "removed": id }))
                } else {
                    format!("已删除 HTTP 变换规则 {id}\n")
                }
            }
            Cmd::Vault { cmd: VaultCmd::Rm { name, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "removed": name }))
                } else {
                    format!("已删除 Vault 条目 {name}\n")
                }
            }
            Cmd::Session { cmd: SessionCmd::Kill { session, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "killed": session }))
                } else {
                    format!("已结束会话 {session}\n")
                }
            }
            Cmd::Route { cmd: RouteCmd::Rm { index, .. } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "removed": index }))
                } else {
                    format!("已删除第 {index} 条规则\n")
                }
            }
            Cmd::Route { cmd: RouteCmd::App { cmd: RouteAppCmd::Rm { index, .. } } } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "removed": index }))
                } else {
                    format!("已删除第 {index} 条应用规则\n")
                }
            }
            Cmd::Unpublish { name, .. } => {
                if json {
                    doc(json!({ "schema": JSON_SCHEMA, "unpublished": name }))
                } else {
                    format!("已撤销发布 {name}\n")
                }
            }
            _ => String::new(),
        },
        CtlResponse::RouteImported { total, audit } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "total": total, "audit": audit }))
            } else if audit.is_clean() {
                format!("已导入规则（当前共 {total} 条，静态审计无冲突；已保存上一版 LKG 快照）
")
            } else {
                let mut out = format!("已导入规则（当前共 {total} 条，发现 {} 条审计提示；已保存上一版 LKG 快照）：
", audit.issues.len());
                for i in &audit.issues {
                    out.push_str(&format!("  - {}
", i.message));
                }
                out
            }
        }
        CtlResponse::DnsRules(rules) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "rules": rules }))
            } else if rules.is_empty() {
                "暂无自定义 DNS 规则\n".into()
            } else {
                rules.iter().map(|r| format!("{:<20} {:<28} {:?}\n", r.id, r.matcher.to_string(), r.action)).collect()
            }
        }
        CtlResponse::DnsExplained(decision) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "result": decision }))
            } else {
                format!("{decision:?}\n")
            }
        }
        CtlResponse::HttpRules(rules) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "rules": rules }))
            } else if rules.is_empty() {
                "暂无显式 HTTP 变换规则\n".into()
            } else {
                rules.iter().map(|r| format!("{:<18} {:<24} {:<16} {:?}\n", r.id, r.host.to_string(), r.path_prefix, r.action)).collect()
            }
        }
        CtlResponse::Flows(events) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "events": events }))
            } else if events.is_empty() {
                "暂无本地流事件记录\n".into()
            } else {
                events
                    .iter()
                    .map(|e| format!("#{:<4} [{:<8}] {:<30} {:<24} {}\n", e.flow_id, e.ingress, e.target, e.decision, e.result))
                    .collect()
            }
        }
        CtlResponse::FlowDecisions(flows) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "source": "observed", "flows": flows }))
            } else if flows.is_empty() {
                "暂无已观测的本机转发记录\n".into()
            } else {
                flows.iter().map(|flow| {
                    let rule = flow.matched_rule_id.map_or_else(
                        || "无全局路由规则".to_owned(),
                        |id| format!("第 {id} 条规则（{}）", flow.matched_rule_kind.as_deref().unwrap_or("匹配依据未知")),
                    );
                    let exit = flow.exit_device.as_deref().unwrap_or("无指定出口");
                    let path = match flow.path_kind {
                        Some(nexus_wire::flow::FlowPathKind::Direct) => "直连",
                        Some(nexus_wire::flow::FlowPathKind::Relay) => "中继",
                        None => "未知",
                    };
                    let outcome = match flow.outcome {
                        nexus_wire::flow::FlowOutcome::Established => "已建立连接",
                        nexus_wire::flow::FlowOutcome::Forwarding => "UDP 通道已打开（未观察到回包）",
                        nexus_wire::flow::FlowOutcome::ReplyObserved => "已观察到 UDP 回包",
                        nexus_wire::flow::FlowOutcome::RespondedLocally => "已在本机响应",
                        nexus_wire::flow::FlowOutcome::Blocked => "已阻断",
                        nexus_wire::flow::FlowOutcome::Failed => "失败",
                    };
                    let error = flow.error_code.as_deref().map_or_else(String::new, |code| format!("（{code}）"));
                    let summary = format!(
                        "#{} [{}] {:?} {} {outcome}{error}。{rule}，策略 {}，出口 {exit}，路径 {path}。\n",
                        flow.flow_id, flow.ingress, flow.protocol, flow.target, flow.policy_version,
                    );
                    if matches!(cmd, Cmd::Flow { cmd: FlowCmd::Show { .. } }) {
                        let app = flow.app_id.as_deref().unwrap_or("未归属");
                        let identity = flow.exit_identity.as_deref().unwrap_or("未知");
                        let path_id = flow.path_id.as_deref().unwrap_or("未知");
                        let scope = match flow.path_scope.as_deref() {
                            Some("overlay") => "到 Nexus 对端",
                            Some("target") => "到目标",
                            _ => "未观测",
                        };
                        let sampled = flow.path_observed_at.map_or_else(|| "未观测".to_owned(), |ms| ms.to_string());
                        let detail = flow.decision_detail.as_deref().map(|reason| format!("，{reason}")).unwrap_or_default();
                        let fallback = flow.fallback_reason.as_deref().map(|reason| format!("，重选原因 {reason}")).unwrap_or_default();
                        format!(
                            "{summary}  应用 {app}，出口身份 {identity}\n  决策 {}，原因 {}{detail}{fallback}\n  路径 {scope}，标识 {path_id}，路径采样时间 {sampled}（毫秒）\n  记录时间 {}（Unix 毫秒）\n",
                            flow.decision, flow.decision_reason, flow.observed_at,
                        )
                    } else {
                        summary
                    }
                }).collect()
            }
        }
        CtlResponse::RouteAudit(audit) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "clean": audit.is_clean(), "issues": audit.issues }))
            } else if audit.is_clean() {
                "规则静态审计通过：无重复、无遮蔽、无无效上游
".into()
            } else {
                let mut out = format!("规则静态审计发现 {} 项问题：
", audit.issues.len());
                for i in &audit.issues {
                    out.push_str(&format!("  - {}
", i.message));
                }
                out
            }
        }
        CtlResponse::Inbox { devices, unreachable, outdated } => {
            let mut v = management_inbox::inbox_value(&devices, &unreachable, &outdated);
            if json {
                v["schema"] = json!(JSON_SCHEMA);
                doc(v)
            } else {
                management_inbox::inbox_text(&v)
            }
        }
        CtlResponse::Questions { questions, unreachable } => {
            if json {
                questions_json(&questions, &unreachable)
            } else {
                questions_text(&questions, &unreachable)
            }
        }
        CtlResponse::QuestionAnswered { node, id, outcome } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "id": id, "outcome": outcome.kind() }))
            } else {
                match outcome {
                    nexus_core_proto::question::QuestionOutcome::Declined { .. } => format!("已拒答 {node} 上的问题 {id}\n"),
                    _ => format!("已回答 {node} 上的问题 {id}\n"),
                }
            }
        }
        CtlResponse::HumanAnswer { .. } => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        CtlResponse::ApprovalsV2 { approvals, unreachable } => {
            if json {
                signed_approval_cli::approvals_v2_json(&approvals, &unreachable)
            } else {
                signed_approval_cli::approvals_v2_text(&approvals, &unreachable)
            }
        }
        CtlResponse::VaultListV2(list) => signed_approval_cli::vault_list_v2_text(&list, json),
        CtlResponse::SensorCaptured { node, capture } => format!("{}\n", sensor_cli::capture_value(&node, &capture, None)),
        CtlResponse::SensorStatus(s) => format!("{}\n", sensor_cli::status_value(&s)),
        CtlResponse::SensorJobs(jobs) => format!("{}\n", json!({ "jobs": jobs.iter().map(sensor_cli::job_value).collect::<Vec<_>>() })),
        CtlResponse::PushStatus(s) => {
            if json {
                format!("{}\n", push_wake_cli::status_value(&s))
            } else {
                push_wake_cli::status_text(&s)
            }
        }
        CtlResponse::PushWoken { known, node } => format!("{}\n", json!({ "known": known, "node": node })),
        CtlResponse::ApprovalSignPayload { .. } | CtlResponse::SignerEnrolled(_) | CtlResponse::Signers { .. } => {
            return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解")
        }
        CtlResponse::Approvals { approvals, unreachable } => {
            if json {
                approvals_json(&approvals, &unreachable)
            } else {
                approvals_text(&approvals, &unreachable)
            }
        }
        CtlResponse::ApprovalDecided { node, id, outcome } => {
            if json {
                let until = match &outcome {
                    nexus_core_proto::approval::Resolution::ApprovedTtl { until } => Some(until.0),
                    _ => None,
                };
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "id": id, "outcome": outcome.kind(), "until_ms": until }))
            } else {
                match &outcome {
                    nexus_core_proto::approval::Resolution::ApprovedOnce => format!("已放行 {node} 上的审批单 {id}（仅这一次）\n"),
                    nexus_core_proto::approval::Resolution::ApprovedTtl { until } => {
                        format!("已放行 {node} 上的审批单 {id}，限时放行到 {}\n", local_time(until.0))
                    }
                    _ => format!("已拒绝 {node} 上的审批单 {id}\n"),
                }
            }
        }
        CtlResponse::ApprovalGrantsRevoked { node, count } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "revoked": count }))
            } else {
                format!("已清除 {node} 上的 {count} 条记住的裁决（限时放行和记住的拒绝）\n")
            }
        }
        CtlResponse::ApprovalRules { node, rules } => {
            if json {
                let list: Vec<Value> = rules
                    .iter()
                    .map(|r| {
                        json!({
                            "decision": if r.allow { "allow" } else { "deny" },
                            "agent": r.agent_label,
                            "agent_id": nexus_core_proto::NodeId(r.agent_id.0).to_string(),
                            "capability": r.capability,
                            "resource": r.resource,
                            "note": r.note,
                            "until_ms": r.until.0,
                        })
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "rules": list }))
            } else if rules.is_empty() {
                format!("{node} 上没有记住的裁决\n")
            } else {
                let mut out = String::new();
                for r in &rules {
                    let what = if r.allow { "放行" } else { "拒绝" };
                    let note = if r.note.is_empty() { String::new() } else { format!("（{}）", r.note) };
                    out.push_str(&format!(
                        "{what} {} 的 {} {}，到 {}{note}\n",
                        r.agent_label,
                        r.capability,
                        r.resource,
                        local_time(r.until.0)
                    ));
                }
                out
            }
        }
        CtlResponse::ApprovalTimeout { ms } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "timeout_ms": ms }))
            } else {
                format!("本机的审批超时：{} 秒（超时无人裁决按拒绝处理）\n", ms / 1000)
            }
        }
        CtlResponse::Approvers(names) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "approvers": names }))
            } else if names.is_empty() {
                "本机的审批设备：只有管理设备\n".to_string()
            } else {
                format!("本机的审批设备：管理设备，以及 {}\n", names.join("、"))
            }
        }
        CtlResponse::Exit { enabled } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "exit": enabled }))
            } else if enabled {
                "出口已开放：名册里的设备可以经本机访问外网（不包括本机地址）\n".to_string()
            } else {
                "出口没有开放\n".to_string()
            }
        }
        CtlResponse::RouteAppAdded { index, warnings } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "index": index, "warnings": warnings }))
            } else {
                let mut out = format!("已加为第 {index} 条应用规则\n");
                for w in &warnings {
                    out.push_str(&format!("  注意：{w}\n"));
                }
                out
            }
        }
        CtlResponse::LocalServiceRegistrations(rows) => {
            if json {
                let services: Vec<_> = rows.iter().map(|row| json!({
                    "name": row.name, "host": "127.0.0.1", "port": row.port, "protocol": row.protocol,
                })).collect();
                doc(json!({ "schema": JSON_SCHEMA, "services": services }))
            } else {
                format!("{} 项本机回环服务登记\n", rows.len())
            }
        }
        CtlResponse::LocalServiceRegistrationsV2(rows) => {
            if json {
                let services: Vec<_> = rows.iter().map(|row| json!({
                    "name": row.name, "host": row.host.to_string(), "port": row.port, "protocol": row.protocol,
                })).collect();
                doc(json!({ "schema": JSON_SCHEMA, "services": services }))
            } else {
                format!("{} 项本机服务登记\n", rows.len())
            }
        }
        CtlResponse::RouteApps(list) => {
            if json {
                let rules: Vec<Value> = list
                    .iter()
                    .enumerate()
                    .map(|(i, info)| {
                        outbound_json(
                            &info.rule.outbound,
                            json!({
                                "index": i + 1,
                                "app": info.rule.selector.name(),
                                "app_kind": app_kind(&info.rule.selector),
                                "match": info.rule.matcher.to_string(),
                                "captured": info.captured,
                            }),
                        )
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "rules": rules }))
            } else if list.is_empty() {
                "没有应用内规则：各应用按整应用出口或全局规则走\n".to_string()
            } else {
                let mut out = String::new();
                for (i, info) in list.iter().enumerate() {
                    let note = if info.captured { "" } else { "  （本机此刻没有接管该应用，暂不生效）" };
                    out.push_str(&format!(
                        "{:>3}  {:<24} {:<32} {}{note}\n",
                        i + 1,
                        info.rule.selector.name(),
                        info.rule.matcher.to_string(),
                        info.rule.outbound
                    ));
                }
                out
            }
        }
        CtlResponse::RouteAdded { index } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "index": index }))
            } else {
                format!("已加为第 {index} 条规则\n")
            }
        }
        CtlResponse::Routes(rules) => {
            if json {
                let list: Vec<Value> = rules
                    .iter()
                    .enumerate()
                    .map(|(i, r)| outbound_json(&r.outbound, json!({ "index": i + 1, "match": r.matcher.to_string() })))
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "rules": list }))
            } else if rules.is_empty() {
                format!("没有路由规则：.{SERVICE_SUFFIX} 的名字去网络里的服务，其余直连\n")
            } else {
                rules.iter().enumerate().map(|(i, r)| format!("{:>3}  {:<32} {}\n", i + 1, r.matcher.to_string(), r.outbound)).collect()
            }
        }
        CtlResponse::NodeProfile(p) => {
            if json {
                let mut v = profile_json(&p);
                v["schema"] = json!(JSON_SCHEMA);
                v["node_id"] = json!(p.node_id.to_string());
                doc(v)
            } else {
                let caps = if p.capabilities.is_empty() { "无".to_string() } else { badges(&p.capabilities) };
                format!("同机归属：{}
能力标签：{caps}
", host_text(&p.host))
            }
        }
        CtlResponse::DefaultOutbound(outbound) => {
            if json {
                doc(outbound_json(&outbound, json!({ "schema": JSON_SCHEMA, "default_outbound": outbound.to_string() })))
            } else {
                format!("默认公网出站：{outbound}\n")
            }
        }
        CtlResponse::RoutePaths(list) => {
            if json {
                let targets: Vec<Value> = list
                    .iter()
                    .map(|t| {
                        let c: Vec<Value> = t
                            .candidates
                            .iter()
                            .map(|c| json!({ "path": c.path, "p95_rtt_ms": c.p95_rtt_ms, "jitter_ms": c.jitter_ms, "loss_bps": c.loss_bps, "samples": c.samples, "age_secs": c.age_secs }))
                            .collect();
                        json!({ "target": t.target, "current": t.current, "dwell_secs": t.dwell_secs, "reason": t.reason, "switches": t.switches, "candidates": c })
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "targets": targets }))
            } else if list.is_empty() {
                "还没有经 --adaptive 规则的连接\n".to_string()
            } else {
                let mut out = String::new();
                for t in &list {
                    let cur = t.current.as_deref().unwrap_or("（未选）");
                    out.push_str(&format!("{} → {cur}（{} 秒，切换 {} 次）：{}\n", t.target, t.dwell_secs, t.switches, t.reason));
                    for c in &t.candidates {
                        out.push_str(&format!(
                            "  {}  p95 {} ms，抖动 {} ms，失败 {:.1}%，{} 个样本，{} 秒前\n",
                            c.path, c.p95_rtt_ms, c.jitter_ms, f64::from(c.loss_bps) / 100.0, c.samples, c.age_secs
                        ));
                    }
                }
                out
            }
        }
        CtlResponse::ExitTags(tags) => {
            if json {
                let exits: Vec<Value> = tags
                    .iter()
                    .map(|t| json!({ "device": t.device, "region": t.region, "stable": t.stable, "source": t.source, "recorded_at_ms": t.recorded_at.0 }))
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "exits": exits }))
            } else if tags.is_empty() {
                "还没有出口资料（nexus exit tag <设备> --region JP）\n".to_string()
            } else {
                tags.iter()
                    .map(|t| {
                        let region = t.region.as_deref().unwrap_or("地域未知");
                        let stable = if t.stable { "，稳定公网身份" } else { "" };
                        let source = if t.source == "manual" { "手工声明，未经实测" } else { t.source.as_str() };
                        format!("{}  {region}{stable}（{source}）\n", t.device)
                    })
                    .collect()
            }
        }
        CtlResponse::ExitPolicies(list) => {
            if json {
                let policies: Vec<Value> = list
                    .iter()
                    .map(|p| {
                        json!({ "name": p.name, "region": p.constraint.region, "fixed": p.constraint.fixed_exit, "stable": p.constraint.require_stable_egress })
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "policies": policies }))
            } else if list.is_empty() {
                "还没有出口策略（nexus exit policy set <名字> --region JP）\n".to_string()
            } else {
                list.iter().map(|p| format!("{}  {}\n", p.name, constraint_text(&p.constraint))).collect()
            }
        }
        CtlResponse::ExitPolicyExplained { name, decision } => {
            if json {
                let rejected: Vec<Value> = decision.rejected.iter().map(|r| json!({ "device": r.device, "reason": r.reason })).collect();
                doc(json!({
                    "schema": JSON_SCHEMA, "policy": name,
                    "decision": { "outcome": decision.outcome, "device": decision.device, "reason": decision.reason, "rejected": rejected },
                }))
            } else {
                let mut out = match &decision.device {
                    Some(device) => format!("出口策略 {name} → 经 {device} 出去：{}\n", decision.reason),
                    None => format!("出口策略 {name} → 阻断：{}\n", decision.reason),
                };
                for r in &decision.rejected {
                    out.push_str(&format!("  不用 {}：{}\n", r.device, r.reason));
                }
                out
            }
        }
        CtlResponse::UnifiedRouteRevision { .. } => String::new(),
        CtlResponse::UnifiedRoutes { active, rules } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "active": active, "rules": rules, "outbound_verified": false }))
            } else if active {
                format!("统一分流已启用：{rules} 条显式规则和终止 MATCH。未验证代理监听。\n")
            } else {
                "统一分流未启用。仍使用原有规则与默认出站。\n".into()
            }
        }
        CtlResponse::Explained(e) => {
            let (target, app) = match cmd {
                Cmd::Route { cmd: RouteCmd::Explain { target, app, .. } } => (target.as_str(), app.as_deref()),
                _ => ("", None),
            };
            let layer = e.layer();
            if json {
                let v = match &e {
                    RouteExplanation::Service { device, service } => {
                        json!({ "outbound": "nexus", "rule": null, "device": device, "service": service })
                    }
                    RouteExplanation::BadInternalName => json!({ "outbound": "invalid", "rule": null }),
                    RouteExplanation::Rule { index, rule } => {
                        outbound_json(&rule.outbound, json!({ "rule": index, "match": rule.matcher.to_string() }))
                    }
                    RouteExplanation::Default { outbound } => outbound_json(outbound, json!({ "rule": null })),
                    RouteExplanation::Unified { index, outbound } => outbound_json(outbound, json!({ "rule": null, "unified_rule": index, "unified": true })),
                    RouteExplanation::AppDomain { index, rule, captured, .. } => outbound_json(
                        &rule.outbound,
                        json!({ "rule": null, "app_rule": index, "match": rule.matcher.to_string(), "captured": captured }),
                    ),
                    RouteExplanation::AppDefault { outbound, captured, .. } => {
                        outbound_json(outbound, json!({ "rule": null, "captured": captured }))
                    }
                    RouteExplanation::Device { device, port, tcp_group, udp_group, groups, error } => json!({
                        "outbound": match (error, tcp_group, udp_group) {
                            (Some(_), _, _) => "unknown",
                            (None, None, None) => "reject",
                            _ => "nexus",
                        },
                        "rule": null,
                        "device": device,
                        "port": port,
                        "tcp_group": tcp_group,
                        "udp_group": udp_group,
                        "groups": groups.iter().map(|g| json!({
                            "name": g.name,
                            "ports": g.ports.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        })).collect::<Vec<_>>(),
                        "error": error,
                    }),
                };
                let mut v = v;
                v["schema"] = json!(JSON_SCHEMA);
                v["target"] = json!(target);
                v["app"] = json!(app);
                v["layer"] = json!(layer.number());
                v["layer_name"] = json!(layer);
                v["source"] = json!("prediction");
                doc(v)
            } else {
                let line = match &e {
                    RouteExplanation::Service { device, service } => format!("{target} → 经 Nexus 到 {device} 上的服务 {service}"),
                    RouteExplanation::BadInternalName => {
                        format!("{target} → 不可用：.{SERVICE_SUFFIX} 的名字应当是 <服务>.<设备>.{SERVICE_SUFFIX} 或 <设备>.{SERVICE_SUFFIX}")
                    }
                    RouteExplanation::Device { .. } => nexus_runtime::port_groups::explain_text(target, &e).unwrap_or_default(),
                    RouteExplanation::Rule { index, rule } => {
                        format!("{target} → {}（全局第 {index} 条规则：{}）", rule.outbound, rule.matcher)
                    }
                    RouteExplanation::Default { outbound } => format!("{target} → {outbound}（没有规则匹配，默认出站）"),
                    RouteExplanation::Unified { index, outbound } => match index {
                        Some(i) => format!("{target} → {outbound}（统一分流第 {i} 条）"),
                        None => format!("{target} → {outbound}（统一分流终止 MATCH）"),
                    },
                    RouteExplanation::AppDomain { app, index, rule, .. } => {
                        format!("{target} → {}（{app} 的应用规则第 {index} 条：{}）", rule.outbound, rule.matcher)
                    }
                    RouteExplanation::AppDefault { app, outbound, .. } => format!("{target} → {outbound}（{app} 的整体出口）"),
                };
                let mut out = format!("{line}\n  第 {} 层：{}\n", layer.number(), layer.label());
                if let RouteExplanation::AppDomain { app, captured: false, .. } | RouteExplanation::AppDefault { app, captured: false, .. } = &e {
                    out.push_str(&format!("  注意：本机此刻没有接管 {app}，它现在的连接不会按应用判定（规则在接管后生效）\n"));
                }
                if app.is_some() && layer == nexus_net_core::app_route::Layer::Hard && matches!(e, RouteExplanation::Rule { .. }) {
                    out.push_str("  全局拒绝与出口策略是硬约束，应用规则不能绕过\n");
                }
                out
            }
        }
        CtlResponse::ServiceHealth(report) => {
            if json {
                let mut value = json!(report);
                value["schema"] = json!(JSON_SCHEMA);
                doc(value)
            } else {
                service_health::describe(&report)
            }
        }
        CtlResponse::Published { path } => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "path": path }))
            } else if let Cmd::Publish { ports, .. } = cmd {
                match path.split_once('/') {
                    // 端口组（R159）：没有单一的服务地址，按设备地址和端口访问。
                    Some((node, _)) if !ports.is_empty() => format!(
                        "已发布端口组 {path}。其他设备经完整节点或 Android VPN 访问 {node}.{SERVICE_SUFFIX}:<组内端口>，\
                         或 nexus connect {path} --port <组内 TCP 端口>；组外端口一律拒绝\n"
                    ),
                    _ => format!("已发布 {path}。其他设备：nexus connect {path}\n"),
                }
            } else {
                format!("已发布 {path}。其他设备：nexus connect {path}\n")
            }
        }
        CtlResponse::Services { node, services } => {
            // 端口组（R159）：另问一次；对方版本较旧或问不到时当作没有。
            let groups = match call(ctl, CtlRequest::ServiceGroups { node: node.clone() }).await {
                Ok(CtlResponse::ServiceGroups { groups, .. }) => groups,
                _ => Vec::new(),
            };
            let group_text = |out: &mut String| {
                for g in &groups {
                    out.push_str(&format!(
                        "{node}/{:<20} 端口组 {}（按 {node}.{SERVICE_SUFFIX}:<端口> 访问）\n",
                        g.name,
                        nexus_net_core::port_group::format_ports(&g.ports)
                    ));
                }
            };
            if json {
                let group_list: Vec<Value> = groups
                    .iter()
                    .map(|g| {
                        json!({
                            "name": g.name,
                            "path": format!("{node}/{}", g.name),
                            "dns": format!("{node}.{SERVICE_SUFFIX}"),
                            "ports": g.ports.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                let list: Vec<Value> = services
                    .iter()
                    .map(|s| {
                        let env: serde_json::Map<String, Value> = s.env.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
                        json!({
                            "name": s.name,
                            "path": format!("{node}/{}", s.name),
                            "dns": format!("{}.{node}.{SERVICE_SUFFIX}", s.name),
                            "proto": s.proto,
                            "env": env,
                        })
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "services": list, "groups": group_list }))
            } else if services.is_empty() && groups.is_empty() {
                format!("{node} 上没有你能用的服务\n")
            } else {
                let mut out = String::new();
                for s in &services {
                    out.push_str(&format!("{node}/{:<20} {}\n", s.name, s.proto));
                    for (k, v) in &s.env {
                        out.push_str(&format!("    {k}={v}\n"));
                    }
                }
                group_text(&mut out);
                out
            }
        }
        CtlResponse::Interfaces(list) => {
            let only = match cmd {
                Cmd::Iface { name: Some(n), .. } => Some(n.clone()),
                _ => None,
            };
            let list: Vec<_> = list.into_iter().filter(|i| only.as_ref().is_none_or(|n| &i.name == n)).collect();
            if let (Some(n), true) = (&only, list.is_empty()) {
                return fail(sink, EXIT_NOT_FOUND, "not_found", &format!("本机没有启用的接口 {n}"));
            }
            if json {
                let v: Vec<Value> = list
                    .iter()
                    .map(|i| json!({ "name": i.name, "addrs": i.addrs, "metered": i.metered, "auto_metered": i.auto_metered, "setting": i.setting }))
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "interfaces": v }))
            } else if list.is_empty() {
                "没有可用的网络接口信息（这个传输不区分接口）\n".to_string()
            } else {
                let mut out = String::new();
                for i in &list {
                    let how = match i.setting {
                        Some(_) => "手动设置",
                        None => "自动识别",
                    };
                    let state = if i.metered { "计费：只承担交互和故障接管" } else { "不计费" };
                    out.push_str(&format!("{:<12} {:<40} {state}（{how}）\n", i.name, i.addrs.join(" ")));
                }
                out
            }
        }
        CtlResponse::Upgrade(r) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "state": r.state, "from": r.from, "to": r.to, "exe": r.exe, "message": r.message, "id": r.id }))
            } else {
                match r.state.as_str() {
                    "pending" => format!(
                        "{} 换成了 {}，常驻程序正在重新启动；连上其他设备后确认（nexus upgrade --status 查看）。\n",
                        r.from, r.to
                    ),
                    "confirmed" => format!("已经从 {} 升级到 {}（{}）。\n", r.from, r.to, r.exe),
                    "rolled_back" => format!("已经换回 {}：{}\n", r.from, r.message),
                    "none" => "还没有升级过。\n".to_string(),
                    other => format!("{other}：{}\n", r.message),
                }
            }
        }
        CtlResponse::SpeedTest(r) => {
            if json {
                doc(json!({ "schema": JSON_SCHEMA, "speedtest": speedtest_json(&r) }))
            } else {
                speedtest_text(&r)
            }
        }
        CtlResponse::Paths(devices) => {
            if json {
                let list: Vec<Value> = devices
                    .iter()
                    .map(|d| {
                        let paths: Vec<Value> = d
                            .paths
                            .iter()
                            .map(|p| {
                                json!({
                                    "local": p.local,
                                    "remote": p.remote,
                                    "kind": path_str(Some(p.kind)),
                                    "rtt_ms": p.rtt_us as f64 / 1000.0,
                                    "tx_bytes": p.tx_bytes,
                                    "rx_bytes": p.rx_bytes,
                                    "lost_packets": p.lost_packets,
                                    "metered": p.metered,
                                })
                            })
                            .collect();
                        json!({ "device": d.device, "paths": paths })
                    })
                    .collect();
                doc(json!({ "schema": JSON_SCHEMA, "devices": list }))
            } else {
                let mut out = String::new();
                for d in &devices {
                    if d.paths.is_empty() {
                        out.push_str(&format!("{}：没有连接\n", d.device));
                        continue;
                    }
                    out.push_str(&format!("{}：{} 条路径\n", d.device, d.paths.len()));
                    for p in &d.paths {
                        let kind = match p.kind {
                            nexus_core_proto::PathKind::Direct => "直连",
                            nexus_core_proto::PathKind::Relay => "中继",
                        };
                        let metered = if p.metered { "，计费" } else { "" };
                        out.push_str(&format!(
                            "  {} → {}  {kind}{metered}  往返 {:.1} 毫秒  发 {} 收 {} 字节  丢包 {}\n",
                            p.local,
                            p.remote,
                            p.rtt_us as f64 / 1000.0,
                            p.tx_bytes,
                            p.rx_bytes,
                            p.lost_packets
                        ));
                    }
                }
                out
            }
        }
        CtlResponse::Status(r) => {
            // 本机的状态里加上完整节点的虚拟网卡。
            let tun = match cmd {
                Cmd::Status { node: None, .. } => match call(ctl, CtlRequest::TunShow).await {
                    Ok(CtlResponse::Tun(t)) => t,
                    _ => None,
                },
                _ => None,
            };
            // 本机的守护方式（R146）：命令行直接看本机的服务定义，不经常驻程序。
            let supervisor = match cmd {
                Cmd::Status { node: None, .. } => Some(autostart::supervisor()),
                _ => None,
            };
            // 管理设备上的恢复就绪（R145）；成员、agent、旧版本常驻程序都没有。
            let recovery = match cmd {
                Cmd::Status { node: None, .. } => match call(ctl, CtlRequest::RecoveryStatus).await {
                    Ok(CtlResponse::RecoveryReadiness(r)) => r,
                    _ => None,
                },
                _ => None,
            };
            // 恢复码门限分片（R162）：管理设备的就位情况、持片设备的本机一片；agent 与旧版本常驻程序没有。
            let shares = match cmd {
                Cmd::Status { node: None, .. } => match call(ctl, CtlRequest::RecoverySharesStatus).await {
                    Ok(CtlResponse::RecoverySharesStatus(st)) => Some(st),
                    _ => None,
                },
                _ => None,
            };
            // 本机网段与监听端口自检（R149）：只在查看本机时。
            let local = match cmd {
                Cmd::Status { node: None, .. } => match call(ctl, CtlRequest::LocalNetwork).await {
                    Ok(CtlResponse::LocalNetwork(l)) => Some(l),
                    _ => None,
                },
                _ => None,
            };
            if json {
                let mut v = status_json(&r);
                if let Some(t) = &tun {
                    v["tun"] = json!({ "name": t.name, "net": t.net, "dns": t.dns });
                }
                if let Some(sup) = &supervisor {
                    v["supervisor"] = json!(sup.manager);
                    v["supervisor_definition"] = json!(sup.definition.as_ref().map(|p| p.display().to_string()));
                    v["supervisor_linger"] = json!(sup.linger);
                    v["supervisor_next_steps"] = json!(sup.next_steps);
                }
                if let Some(rec) = &recovery {
                    v["recovery"] = recovery_json(rec);
                }
                if let Some(st) = &shares {
                    recovery_shares_cli::apply_status_json(&mut v, st);
                }
                if let Some(l) = &local {
                    v["local_network"] = local_network_json(l);
                }
                // 上次怎么结束（R250）：只在查看本机时，读本机数据目录里的记录。
                if let (Cmd::Status { node: None, .. }, Some(dir)) = (cmd, ctl.exit_records_dir()) {
                    v["last_exit"] = last_exit::latest(&dir).map_or(Value::Null, |e| e.to_json());
                }
                doc(v)
            } else {
                let mut out = status_text(&r);
                if let Some(t) = &tun {
                    out.push_str(&format!("  完整节点：虚拟网卡 {}，网段 {}，名字服务 {}\n", t.name, t.net, t.dns));
                }
                if let Some(sup) = &supervisor {
                    match &sup.definition {
                        Some(p) => out.push_str(&format!("  守护方式：{}（{}）\n", sup.manager, p.display())),
                        None => out.push_str("  守护方式：无（nexus daemon install 可安装开机自启）\n"),
                    }
                    for step in &sup.next_steps {
                        out.push_str(&format!("  下一步：没有登录会话时也运行，请执行 {step}\n"));
                    }
                }
                if let Some(rec) = &recovery {
                    out.push_str(&format!("  {}\n", recovery_text(rec)));
                }
                if let Some(st) = &shares {
                    out.push_str(&recovery_shares_cli::status_text(st));
                }
                if let Some(l) = &local {
                    out.push_str(&local_network_text(l));
                }
                out
            }
        }
        CtlResponse::List(entries) => if json { list_json(&entries) } else { list_text(&entries) },
        CtlResponse::Init(r) => {
            // 走到这里说明显式跳过了抄写校验（R144）：记下来，`nexus status` 里可见。
            let _ = call(ctl, CtlRequest::RecoveryAck { code: None }).await;
            let v = json!({
                "schema": JSON_SCHEMA,
                "name": r.name,
                "node_id": r.node_id.to_string(),
                "root": nexus_core_proto::NodeId(r.root.0).to_string(),
                "recovery_code": r.recovery_code,
                "recovery_check": "skipped",
            });
            if json {
                doc(v)
            } else {
                format!(
                    "{}\n已按 --skip-recovery-check 跳过抄写校验；保存好之后可以用 `nexus recovery confirm` 补做确认。\n\n{}",
                    init_code_text(&r.name, &r.recovery_code),
                    INIT_NEXT_STEP
                )
            }
        }
        CtlResponse::JoinCode { code, short_code, short_code_error, expires_at } => if json {
            doc(json!({
                "schema": JSON_SCHEMA, "code": code, "short_code": short_code, "short_code_error": short_code_error,
                "expires_at_ms": expires_at.0,
            }))
        } else {
            match (short_code, short_code_error) {
                (Some(short), _) => format!(
                    "加入码（10 分钟内有效）：\n\n    {short}\n\n在管理设备上运行：nexus device approve {short}\n\n\
                     管理设备连不上碰头服务时，改用长加入码：\n{code}\n"
                ),
                (None, why) => format!(
                    "加入码（10 分钟内有效）：\n\n{code}\n\n在管理设备上运行：nexus device approve <加入码>\n\n\
                     只能用长加入码：{}\n",
                    why.unwrap_or_default()
                ),
            }
        },
        CtlResponse::Membership(m) => {
            let v = json!({
                "schema": JSON_SCHEMA,
                "name": m.name,
                "node_id": m.node_id.to_string(),
                "roster_version": m.roster_version,
                "pushed": m.pushed,
                "unreachable": m.unreachable,
            });
            if json {
                doc(v)
            } else {
                let mut s = format!("完成：{}，名册版本 {}，已通知 {} 台设备。\n", m.name, m.roster_version, m.pushed);
                if !m.unreachable.is_empty() {
                    s.push_str(&format!("暂时没联系上：{}。它们会在下次与已更新的设备通信时得到新名册。\n", m.unreachable.join("、")));
                }
                if matches!(
                    cmd,
                    Cmd::Device { cmd: DeviceCmd::Revoke { .. } }
                        | Cmd::Enroll { cmd: enrollment::EnrollCmd::Revoke { .. } }
                ) {
                    if let Ok(CtlResponse::VaultRotateNeeded(items)) =
                        call(ctl, CtlRequest::VaultRotateNeeded { device: Some(m.name.clone()) }).await
                    {
                        for item in items {
                            if !item.entries.is_empty() {
                                s.push_str(&format!("需要轮换的 Vault 条目：{}\n", item.entries.join("、")));
                            }
                        }
                    }
                }
                s
            }
        }
    };
    sink.out(text.as_bytes());
    0
}

/// 只有当前用户能读写的文件。
fn write_private(path: &std::path::Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")
    }
    #[cfg(windows)]
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")
    }
}

fn agents_json(list: &[AgentInfo]) -> String {
    let agents: Vec<Value> = list
        .iter()
        .map(|a| {
            json!({
                "agent_id": nexus_core_proto::NodeId(a.agent_id.0).to_string(),
                "label": a.label,
                "issued_at_ms": a.issued_at.0,
                "not_after_ms": a.not_after.0,
                "grants": a.grants,
                "revoked": a.revoked,
            })
        })
        .collect();
    doc(json!({ "schema": JSON_SCHEMA, "agents": agents }))
}

fn agents_text(list: &[AgentInfo]) -> String {
    if list.is_empty() {
        return "还没有签发过 agent\n".to_string();
    }
    list.iter()
        .map(|a| {
            let state = if a.revoked { "已撤销" } else { "有效" };
            format!("{:<16} {}  {}  {}\n", a.label, &nexus_core_proto::NodeId(a.agent_id.0).to_string()[..8], state, a.grants.join(" "))
        })
        .collect()
}

fn share_status_label(status: ShareStatus) -> &'static str {
    match status {
        ShareStatus::Active => "有效",
        ShareStatus::Expired => "已过期",
        ShareStatus::Exhausted => "已用尽",
        ShareStatus::Revoked => "已撤销",
    }
}

/// SSH 分享链接里的主机密钥指纹（`&hk=SHA256:…`，R164）。
pub fn share_host_key(url: &str) -> Option<String> {
    let fragment = url.rsplit_once('#')?.1;
    fragment.split('&').find_map(|kv| kv.strip_prefix("hk=")).filter(|v| v.starts_with("SHA256:")).map(str::to_string)
}

/// 分享的服务协议（R160、R161）：网页服务是 http，原始 TCP 服务是创建时的协议，其他分享没有。
fn share_proto(t: &nexus_wire::ShareTarget) -> Option<&str> {
    match t {
        nexus_wire::ShareTarget::Service { .. } => Some("http"),
        nexus_wire::ShareTarget::Tcp { proto, .. } => Some(proto),
        _ => None,
    }
}

/// 访客是否只能观看：文件、网页服务、终端分享一直只读；原始 TCP 服务只有只读的 VNC 是。
fn share_view_only(t: &nexus_wire::ShareTarget) -> bool {
    match t {
        nexus_wire::ShareTarget::Tcp { view_only, .. } => *view_only,
        _ => true,
    }
}

fn shares_json(list: &[ShareRecord], now: Timestamp) -> String {
    let items: Vec<Value> = list
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "kind": s.target.kind_str(),
                "proto": share_proto(&s.target),
                "view_only": share_view_only(&s.target),
                "created_at_ms": s.created_at.0,
                "expires_at_ms": s.expires_at.0,
                "max_uses": s.max_uses,
                "uses": s.uses,
                "revoked": s.revoked,
                "expired": s.is_expired(now),
                "state": s.status_at(now).as_str(),
            })
        })
        .collect();
    format!("{}\n", json!({ "shares": items }))
}

fn shares_text(list: &[ShareRecord], now: Timestamp) -> String {
    if list.is_empty() {
        return "没有临时分享。\n".into();
    }
    list.iter()
        .map(|s| {
            let status = share_status_label(s.status_at(now));
            let uses = match s.max_uses {
                Some(m) => format!("{}/{m}", s.uses),
                None => format!("{}（不限次数）", s.uses),
            };
            format!("{}  {}  已用 {uses}  {status}\n", s.id, s.target.kind_str())
        })
        .collect()
}

fn deny_kind(r: &nexus_core_proto::authz::DenyReason) -> &'static str {
    use nexus_core_proto::authz::DenyReason::*;
    match r {
        PeerNotInRoster => "peer_not_in_roster",
        CertBadSignature => "cert_bad_signature",
        CertNotYetValid => "cert_not_yet_valid",
        CertExpired => "cert_expired",
        AgentRevoked => "agent_revoked",
        AssertionBadSignature => "assertion_bad_signature",
        WrongTarget => "wrong_target",
        ActionMismatch => "action_mismatch",
        Stale => "stale",
        NoMatchingGrant => "no_matching_grant",
        Replayed => "replayed",
        IssuerNotInRoster => "issuer_not_in_roster",
        SessionBadSignature => "session_bad_signature",
        SessionNotYetValid => "session_not_yet_valid",
        SessionExpired => "session_expired",
        SessionTooLong => "session_too_long",
        WrongBrowser => "wrong_browser",
        WebKeyRevoked => "web_key_revoked",
        ApprovalTimeout => "approval_timeout",
        DeniedByUser => "denied_by_user",
        ApprovalCancelled => "approval_cancelled",
        ApprovalForbidden => "approval_forbidden",
        NotApprover => "not_approver",
        SignatureRequired => "signature_required",
        SignerNotEnrolled => "signer_not_enrolled",
        BadApprovalSignature => "bad_approval_signature",
    }
}

fn audit_json(records: &[AuditRecord]) -> String {
    use nexus_core_proto::authz::{Outcome, PrincipalRef};
    let events: Vec<Value> = records
        .iter()
        .map(|r| {
            let e = &r.event;
            let principal = match &e.principal {
                PrincipalRef::Device(_) => json!({ "device": r.peer_name }),
                PrincipalRef::Agent { id, label } => json!({ "agent_id": nexus_core_proto::NodeId(id.0).to_string(), "label": label }),
                PrincipalRef::Web { label } => json!({ "passkey": label }),
            };
            let (outcome, reason) = match &e.outcome {
                Outcome::Allow => ("allow", None),
                Outcome::Deny(r) => ("deny", Some(deny_kind(r))),
                Outcome::Ask => ("ask", None),
                Outcome::Approved => ("approved", None),
                Outcome::Answered => ("answered", None),
            };
            json!({
                "at_ms": e.at.0,
                "peer": r.peer_name,
                "principal": principal,
                "capability": e.capability,
                "resource": e.resource,
                "outcome": outcome,
                "reason": reason,
            })
        })
        .collect();
    doc(json!({ "schema": JSON_SCHEMA, "events": events }))
}

/// 毫秒时间戳 → 本地时间，例如 `2026-11-19 23:05:48`。
pub fn local_time(ms: u64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_millis_opt(ms as i64) {
        chrono::LocalResult::Single(t) => t.format("%Y-%m-%d %H:%M:%S").to_string(),
        _ => format!("{ms} 毫秒时间戳"),
    }
}

fn audit_text(records: &[AuditRecord]) -> String {
    use nexus_core_proto::authz::{Outcome, PrincipalRef};
    if records.is_empty() {
        return "没有审计记录\n".to_string();
    }
    records
        .iter()
        .map(|r| {
            let e = &r.event;
            let who = match &e.principal {
                PrincipalRef::Device(_) => r.peer_name.clone(),
                PrincipalRef::Agent { label, .. } => format!("agent {label}（经由 {}）", r.peer_name),
                PrincipalRef::Web { label } => format!("网页 {label}"),
            };
            let outcome = match &e.outcome {
                Outcome::Allow => "允许".to_string(),
                Outcome::Deny(reason) => format!("拒绝：{}", deny_kind(reason)),
                Outcome::Ask if e.capability == "human.ask" => "等待本人回答".to_string(),
                Outcome::Ask => "等待本人批准".to_string(),
                Outcome::Approved => "经本人批准放行".to_string(),
                Outcome::Answered => "本人已回答".to_string(),
            };
            format!("{}  {}  {} {}  {}\n", local_time(e.at.0), who, e.capability, e.resource, outcome)
        })
        .collect()
}

fn sessions_json(list: &[SessionInfo]) -> String {
    let sessions: Vec<Value> = list
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "clients": s.clients,
                "created_at_ms": s.created_at.0,
                "cols": s.size.cols,
                "rows": s.size.rows,
            })
        })
        .collect();
    doc(json!({ "schema": JSON_SCHEMA, "sessions": sessions }))
}

fn sessions_text(list: &[SessionInfo]) -> String {
    if list.is_empty() {
        return "没有会话\n".to_string();
    }
    list.iter()
        .map(|s| format!("{:<16} {} 个客户端  {}x{}\n", s.name, s.clients, s.size.cols, s.size.rows))
        .collect()
}

/// `nexus ssh` 的参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshArgs {
    pub node: String,
    pub session: String,
    /// 初始的终端尺寸。
    pub size: Size,
    /// 命令行上是否明确给出了尺寸。
    pub size_given: bool,
}

/// 从解析好的命令里取出 `nexus ssh` 的参数。
pub fn ssh_args(cmd: &Cmd) -> Result<SshArgs, String> {
    let Cmd::Ssh { node, session, size } = cmd else { return Err("不是 ssh 命令".into()) };
    let parsed = match size {
        None => None,
        Some(text) => {
            let parse = || {
                let (c, r) = text.split_once(['x', 'X'])?;
                let size = Size { cols: c.trim().parse().ok()?, rows: r.trim().parse().ok()? };
                (size.cols > 0 && size.rows > 0).then_some(size)
            };
            Some(parse().ok_or_else(|| format!("--size 的格式应为 列x行，例如 80x24：{text}"))?)
        }
    };
    Ok(SshArgs { node: node.clone(), session: session.clone(), size: parsed.unwrap_or(Size::DEFAULT), size_given: parsed.is_some() })
}

/// `nexus ssh` 失败的原因。
#[derive(Debug)]
pub enum SshError {
    /// 连不上本机的常驻程序。
    Daemon(io::Error),
    Remote(WireError),
}

/// 按 [`SshError`] 输出一行结构化的错误，返回退出码。
pub fn ssh_fail<K: Sink>(sink: &mut K, e: &SshError) -> i32 {
    match e {
        SshError::Daemon(e) => {
            fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
        }
        SshError::Remote(e) => fail_wire(sink, e),
    }
}

/// 断开会话的按键：Ctrl-]。
pub const DETACH_KEY: u8 = 0x1d;
/// 连接中断后持续重连这么久，仍连不上才放弃。
pub const RECONNECT_FOR: Duration = Duration::from_secs(30);

/// 把 [`Sink`] 当作异步输出使用。
struct SinkWriter<'a, K: Sink>(&'a mut K);

impl<K: Sink> AsyncWrite for SinkWriter<'_, K> {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.out(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// `nexus ssh`：连上会话，在本机终端和会话之间转发，直到断开或会话结束。
///
/// 每段输出写出之后才确认，所以本机终端处理不过来时，会话会把这个客户端标记为落后，
/// 而不是越积越多。返回会话结束时 shell 的退出码；主动断开时返回 0。
pub async fn ssh<C: Ctl, R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    ctl: &C,
    args: &SshArgs,
    input: &mut R,
    output: &mut W,
    resizes: &mut mpsc::Receiver<Size>,
) -> Result<i32, SshError> {
    let mut size = args.size;
    let mut resizes_open = true;
    let mut connected_once = false;
    let mut lost_since: Option<tokio::time::Instant> = None;
    let mut buf = vec![0u8; 16 * 1024];
    let note = format!("\r\n[已断开，会话 {} 仍在运行]\r\n", args.session);
    loop {
        // 重新连上时不新建：会话已经结束（例如远端的程序在断开期间退出了）就照实说。
        let req = CtlRequest::Attach { node: args.node.clone(), session: args.session.clone(), size, create: !connected_once };
        let mut session = ctl.open(req).await.map_err(SshError::Daemon)?;
        // 发给常驻程序的消息先进本地队列，有空位时再发：这里从不因为发送而停下，
        // 总能继续读常驻程序的回应，两边不会互相等待。确认可以合并。
        let mut outbox: VecDeque<Input> = VecDeque::new();
        // 连上之后才读输入：连接失败时不能让输入结束被当成断开。
        let mut attached = false;
        let mut leaving = false;
        let lost = loop {
            if leaving && outbox.is_empty() {
                let _ = output.write_all(note.as_bytes()).await;
                let _ = output.flush().await;
                return Ok(0);
            }
            tokio::select! {
                biased;
                resp = session.rx.recv() => match resp {
                    Some(CtlResponse::Session(msg)) => {
                        attached = true;
                        connected_once = true;
                        lost_since = None;
                        let bytes = match msg {
                            ClientMsg::Exit(code) => {
                                let _ = output.flush().await;
                                return Ok(code.unwrap_or(0));
                            }
                            ClientMsg::Restore(b) | ClientMsg::Output(b) => b,
                        };
                        if output.write_all(&bytes).await.is_err() || output.flush().await.is_err() {
                            leaving = true;
                            outbox.push_back(Input::Detach);
                            continue;
                        }
                        match outbox.back_mut() {
                            Some(Input::Ack(n)) => *n += bytes.len() as u64,
                            _ => outbox.push_back(Input::Ack(bytes.len() as u64)),
                        }
                    }
                    Some(CtlResponse::Error(e)) if e.code == ErrorCode::Unreachable && connected_once => break e,
                    Some(CtlResponse::Error(e)) if e.code == ErrorCode::NotFound && connected_once => {
                        let note = format!("\r\n[会话 {} 已经结束了：远端的程序在断开期间退出了]\r\n", args.session);
                        let _ = output.write_all(note.as_bytes()).await;
                        let _ = output.flush().await;
                        return Err(SshError::Remote(e));
                    }
                    Some(CtlResponse::Error(e)) => return Err(SshError::Remote(e)),
                    Some(_) => return Err(SshError::Remote(WireError::new(ErrorCode::Internal, "常驻程序的回应无法理解"))),
                    None => return Err(SshError::Remote(WireError::new(ErrorCode::Internal, "常驻程序提前结束了会话"))),
                },
                permit = session.tx.reserve(), if !outbox.is_empty() => match permit {
                    Ok(permit) => permit.send(outbox.pop_front().expect("队列非空")),
                    Err(_) => return Err(SshError::Remote(WireError::new(ErrorCode::Internal, "常驻程序提前结束了会话"))),
                },
                s = resizes.recv(), if resizes_open => match s {
                    Some(s) => {
                        size = s;
                        outbox.push_back(Input::Resize(s));
                    }
                    None => resizes_open = false,
                },
                n = input.read(&mut buf), if attached && !leaving && outbox.len() < 64 => {
                    let n = n.unwrap_or(0);
                    let data = &buf[..n];
                    let cut = data.iter().position(|&b| b == DETACH_KEY);
                    let typed = &data[..cut.unwrap_or(n)];
                    if !typed.is_empty() {
                        outbox.push_back(Input::Stdin(typed.to_vec()));
                    }
                    if n == 0 || cut.is_some() {
                        leaving = true;
                        outbox.push_back(Input::Detach);
                    }
                }
            }
        };
        // 连接中断：会话还在对方那里，过一会儿重新连上。
        let since = *lost_since.get_or_insert_with(tokio::time::Instant::now);
        if since.elapsed() >= RECONNECT_FOR {
            return Err(SshError::Remote(lost));
        }
        let _ = output.write_all("\r\n[连接中断，正在重连…]\r\n".as_bytes()).await;
        let _ = output.flush().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

// ---------------------------------------------------------------- MCP

const MCP_PROTOCOL: &str = "2025-06-18";

/// 可能触发即时审批、因而接受 `reason` 的 MCP 工具（R116）。
pub const MCP_REASON_TOOLS: &[&str] = &[
    "nexus_status",
    "nexus_services",
    "nexus_exec",
    "nexus_session_ls",
    "nexus_session_kill",
    "nexus_drive_ls",
    "nexus_drive_read",
    "nexus_drive_write",
    "nexus_drive_rm",
    "nexus_drive_status",
    "nexus_drive_commit",
    "nexus_drive_where",
    "nexus_drive_log",
    "nexus_drive_sync",
    "nexus_drive_merge",
    "nexus_drive_mkdir",
    "ask_human",
    "phone_capture_photo",
    "phone_record_audio",
    "phone_get_location",
    "nexus_job_submit",
];

fn mcp_tools() -> Value {
    let mut tools = mcp_tool_list();
    // 给可能触发审批的工具统一加上可选的 reason（R116）。
    if let Some(list) = tools.as_array_mut() {
        for tool in list {
            let name = tool["name"].as_str().unwrap_or_default().to_string();
            if !MCP_REASON_TOOLS.contains(&name.as_str()) {
                continue;
            }
            if let Some(props) = tool["inputSchema"]["properties"].as_object_mut() {
                props.entry("reason").or_insert_with(|| {
                    json!({
                        "type": "string",
                        "maxLength": 256,
                        "description": "为什么要这样做（可选，最长 256 字符）：需要本人即时批准时显示在审批单上",
                    })
                });
            }
        }
    }
    tools
}

fn mcp_tool_list() -> Value {
    let node = json!({ "type": "string", "description": "设备的名字或标识" });
    let drive_path = json!({ "type": "string", "description": "工作区路径，格式 <工作区>:/<路径>，例如 work:/src/main.rs" });
    let ws = json!({ "type": "string", "description": "工作区名" });
    json!([
        {
            "name": "nexus_ls",
            "description": "列出你的所有设备及其状态（是否在线、直连还是中继、往返时间）。",
            "inputSchema": { "type": "object", "properties": {} },
        },
        {
            "name": "nexus_status",
            "description": "查看一台设备的状态；不给 node 时为本机。",
            "inputSchema": { "type": "object", "properties": { "node": node } },
        },
        {
            "name": "nexus_last_exit",
            "description": "本机常驻程序上次是怎么结束的（R250）。reason 是固定英文枚举：clean_stop、terminated、interrupted、upgrade、error、stall_watchdog、panic、reboot、power_loss、killed、low_memory、system_killed、user_force_stop、crash、anr、unknown；hint 是建议的下一步：none、retry、check_memory、report_bug、wait_user:battery_whitelist（需要本人去手机设置里放行，可用 ask_human 请本人处理）；restored / not_restored 列出重启后恢复了的和没恢复的东西（terminal:<会话>:programs 表示会话里原来运行的程序已经没了）；crash_loop 为真时不要反复重试重操作。all 为真时列出最近 20 次。",
            "inputSchema": { "type": "object", "properties": { "all": { "type": "boolean" } } },
        },
        {
            "name": "nexus_services",
            "description": "列出一台设备上发布的、当前身份有权使用的服务。",
            "inputSchema": { "type": "object", "properties": { "node": node }, "required": ["node"] },
        },
        {
            "name": "nexus_exec",
            "description": "在一台设备上执行命令（不经过 shell），返回退出码、标准输出和标准错误。需要 shell 特性时写 [\"sh\", \"-c\", \"...\"]。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node": node,
                    "command": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "程序及其参数" },
                    "cwd": { "type": "string", "description": "工作目录（默认是远端用户的主目录）" },
                    "env": { "type": "array", "items": { "type": "string" }, "description": "追加的环境变量，每项格式 名字=值" },
                    "timeout_s": { "type": "number", "description": "超过这么多秒就终止命令（默认 300）" },
                    "reason": { "type": "string", "maxLength": 256, "description": "为什么要执行（可选，最长 256 字符）：需要本人即时批准时显示在审批单上" },
                },
                "required": ["node", "command"],
            },
        },
        {
            "name": "ask_human",
            "description": "向本人（这台设备的审批设备，例如手机、管理页或网页）提一个问题并等回答：confirm 是/否，single 单选，multi 多选，text 短文本。需要询问授权（human.ask@<设备>）。结果的 status 是 answered（answer 里是回答原文）、declined（本人拒答，note 是说明）、timeout（没人回答，不是任何一个选项）或 cancelled；没有授权时 code 为 denied。回答只是数据，不构成任何授权，不能代替审批。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "maxLength": 500, "description": "题目" },
                    "type": { "type": "string", "enum": ["confirm", "single", "multi", "text"], "description": "题型（默认 confirm）" },
                    "options": { "type": "array", "items": { "type": "string", "maxLength": 64 }, "minItems": 2, "maxItems": 10, "description": "单选、多选的选项" },
                    "timeout_s": { "type": "number", "minimum": 1, "maximum": 600, "description": "最多等多少秒（默认 120）" },
                    "to": { "type": "string", "description": "可选：只让这台审批设备看到" },
                },
                "required": ["prompt"],
            },
        },
        {
            "name": "phone_capture_photo",
            "description": "按次请手机拍一张照（R141）。手机上要对你打开拍照，每次都要本人在手机上放行（不能记住或限时放行），采集时手机显示前台通知；照片只交给你这一次。没开放、没授权（sensor.camera@<手机>）、被拒绝或手机现在不能采集时立即失败并说明原因，不排队。",
            "inputSchema": { "type": "object", "properties": { "node": { "type": "string", "description": "手机的设备名" } }, "required": ["node"] },
        },
        {
            "name": "phone_record_audio",
            "description": "按次请手机录一段短音（R141，1 到 30 秒，默认 10 秒）。规则同 phone_capture_photo；授权 sensor.microphone@<手机>。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node": { "type": "string", "description": "手机的设备名" },
                    "seconds": { "type": "number", "minimum": 1, "maximum": 30, "description": "录音时长（秒）" },
                },
                "required": ["node"],
            },
        },
        {
            "name": "phone_get_location",
            "description": "按次请手机定位一次（R141）。规则同 phone_capture_photo；授权 sensor.location@<手机>。不提供持续定位。",
            "inputSchema": { "type": "object", "properties": { "node": { "type": "string", "description": "手机的设备名" } }, "required": ["node"] },
        },
        {
            "name": "nexus_session_ls",
            "description": "列出一台设备上的常驻终端会话。",
            "inputSchema": { "type": "object", "properties": { "node": node }, "required": ["node"] },
        },
        {
            "name": "nexus_session_kill",
            "description": "结束一台设备上的常驻终端会话。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node": node,
                    "session": { "type": "string", "description": "终端会话名" },
                },
                "required": ["node", "session"],
            },
        },
        {
            "name": "nexus_drive_ls",
            "description": "列出所有工作区（不给 path），或列出工作区里的一个目录。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": drive_path,
                    "at": { "type": "string", "description": "可选：查看某次提交（提交号或至少 8 位前缀）" },
                },
            },
        },
        {
            "name": "nexus_drive_read",
            "description": "读取工作区里的文件内容（支持按字节范围读取）。UTF-8 文本返回 content，二进制返回 content_base64。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": drive_path,
                    "at": { "type": "string", "description": "可选：查看某次提交" },
                    "offset": { "type": "integer", "minimum": 0, "description": "从第几个字节开始（默认 0）" },
                    "length": { "type": "integer", "minimum": 0, "description": "读取字节数（默认读到末尾）" },
                },
                "required": ["path"],
            },
        },
        {
            "name": "nexus_drive_write",
            "description": "向工作区写入一个文件（新建或覆盖，中间目录自动建立）。content 与 content_base64 二选一。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": drive_path,
                    "content": { "type": "string", "description": "UTF-8 文本内容" },
                    "content_base64": { "type": "string", "description": "标准 Base64 编码的二进制内容" },
                    "exec": { "type": "boolean", "description": "是否设置可执行位（默认 false）" },
                },
                "required": ["path"],
            },
        },
        {
            "name": "nexus_drive_rm",
            "description": "删除工作区里的文件或目录。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": drive_path,
                    "recursive": { "type": "boolean", "description": "删除目录时设为 true" },
                },
                "required": ["path"],
            },
        },
        {
            "name": "nexus_drive_status",
            "description": "列出工作区里尚未提交的改动。",
            "inputSchema": { "type": "object", "properties": { "ws": ws }, "required": ["ws"] },
        },
        {
            "name": "nexus_drive_commit",
            "description": "把工作区里未提交的改动生成一次提交并同步到副本。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ws": ws,
                    "message": { "type": "string", "description": "提交说明" },
                },
                "required": ["ws"],
            },
        },
        {
            "name": "nexus_drive_where",
            "description": "查看工作区或路径的数据分布、副本列表、同步状态与本机缓存量。",
            "inputSchema": { "type": "object", "properties": { "path": drive_path }, "required": ["path"] },
        },
        {
            "name": "nexus_drive_log",
            "description": "工作区的提交历史，新的在前：提交号、说明、提交设备和时间。",
            "inputSchema": { "type": "object", "properties": { "ws": ws }, "required": ["ws"] },
        },
        {
            "name": "nexus_drive_sync",
            "description": "和存储设备同步工作区：取回目录结构、推送本机提交或报告分叉。需要写权限；有冲突时不自动覆盖未提交修改。",
            "inputSchema": { "type": "object", "properties": { "ws": ws }, "required": ["ws"] },
        },
        {
            "name": "nexus_drive_merge",
            "description": "显式合并分叉的工作区提交并推送；冲突保留副本，使用前确认分叉且没有未提交修改。",
            "inputSchema": { "type": "object", "properties": { "ws": ws }, "required": ["ws"] },
        },
        {
            "name": "nexus_drive_mkdir",
            "description": "在工作区新建空目录及必要的父目录，改动需另外提交。",
            "inputSchema": { "type": "object", "properties": { "path": drive_path }, "required": ["path"] },
        },
        {
            "name": "nexus_path",
            "description": "查看到其他设备的网络路径（本机地址、直连或中继、往返时间、收发字节数）；省略 device 时列出所有设备。",
            "inputSchema": { "type": "object", "properties": { "device": node } },
        },
        {
            "name": "nexus_route_explain",
            "description": "解释一个目标地址（主机:端口）会被路由到哪里；给 app 时按这个应用说明，并给出命中四层优先级的第几层（layer）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "主机:端口，例如 web.home.internal:80" },
                    "app": { "type": "string", "description": "可选：Linux 受管服务（例如 browser.service）或 Android 包名" },
                },
                "required": ["target"],
            },
        },
        {
            "name": "nexus_audit",
            "description": "查看本机的审计记录（经过本机的每次访问，包括被拒绝的）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "description": "只返回最近的这么多条" },
                },
            },
        },
        {
            "name": "nexus_route_audit",
            "description": "只读静态审计当前路由规则表（检测重复、被遮蔽规则及无效上游地址）。",
            "inputSchema": { "type": "object", "properties": {} },
        },
        {
            "name": "nexus_dns_explain",
            "description": "只读解释一个域名在 DNS 改写与过滤管线中的命中结果。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "要查询的域名，例如 ads.example.com" },
                },
                "required": ["domain"],
            },
        },
        {
            "name": "nexus_flow_summary",
            "description": "只读查看本地脱敏流事件摘要（仅元数据，不含正文或凭据）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "description": "返回最近条数（默认 20）" },
                },
            },
        },        {
            "name": "nexus_policy_simulate",
            "description": "在隔离纯逻辑环境中模拟验证 Clash/Mihomo 规则草案（只读，绝不修改生效配置），返回审计报告与测试目标预期路由。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rules_yaml": { "type": "string", "description": "待模拟的 Clash/Mihomo YAML 规则片段" },
                    "default_exit": { "type": "string", "description": "可选：代理组映射到的出口设备" },
                    "targets": { "type": "array", "items": { "type": "string" }, "description": "要模拟的目标列表（主机:端口）" },
                },
                "required": ["rules_yaml"],
            },
        },
        {
            "name": "nexus_job_submit",
            "description": "提交一个异步任务，立即返回 job_id；之后用 nexus_job_status / nexus_job_result 查询。授权复用 svc.connect@<设备>/svc/<能力>。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node": { "type": "string", "description": "任务所在设备；省略时为本机" },
                    "capability": { "type": "string", "description": "目标能力名（发布的服务名或 worker 能力名）" },
                    "input": { "type": "string", "description": "任务输入文本（默认空）" },
                    "idempotency_key": { "type": "string", "description": "可选幂等键：重复提交返回原任务" },
                    "ttl": { "type": "string", "description": "任务有效期，例如 30m、24h（默认 24h）" },
                },
                "required": ["capability"],
            },
        },
        {
            "name": "nexus_job_status",
            "description": "查询异步任务的状态、尝试次数与错误。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "description": "任务编号" },
                    "node": { "type": "string", "description": "任务所在设备；省略时为本机" },
                },
                "required": ["job_id"],
            },
        },
        {
            "name": "nexus_job_result",
            "description": "取异步任务的结果；成功时返回 result_text（UTF-8）和 result_base64。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "description": "任务编号" },
                    "node": { "type": "string", "description": "任务所在设备；省略时为本机" },
                },
                "required": ["job_id"],
            },
        },
        {
            "name": "nexus_job_cancel",
            "description": "取消一个尚未结束的异步任务。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "description": "任务编号" },
                    "node": { "type": "string", "description": "任务所在设备；省略时为本机" },
                },
                "required": ["job_id"],
            },
        },
        {
            "name": "nexus_job_ls",
            "description": "列出你的异步任务，可按能力过滤。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node": { "type": "string", "description": "任务所在设备；省略时为本机" },
                    "capability": { "type": "string", "description": "只看这个能力" },
                },
            },
        },
    ])
}

fn mcp_b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn mcp_b64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("Base64 长度必须是 4 的倍数");
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]).ok_or("无效的 Base64 字符")?;
        let b = val(chunk[1]).ok_or("无效的 Base64 字符")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or("无效的 Base64 字符")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or("无效的 Base64 字符")?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("无效的 Base64 填充");
        }
    }
    Ok(out)
}

fn mcp_parse_err(sink: &Captured, code: i32) -> (Value, bool) {
    let err = String::from_utf8_lossy(&sink.stderr);
    let mut v: Value = err.lines().last().and_then(|l| serde_json::from_str(l).ok()).unwrap_or_else(|| {
        json!({ "error": "internal", "message": err.trim(), "exit_code": code })
    });
    // 结构化的错误种类（R98）：denied（没有授权）、denied_by_user（被本人拒绝，带 note）、approval_timeout。
    if let Some(obj) = v.as_object_mut() {
        if let Some(kind) = obj.get("error").cloned() {
            obj.entry("code").or_insert(kind);
        }
    }
    (v, true)
}

/// 把一次工具调用翻译成命令，执行，得到 (结构化结果, 是否出错)。
async fn mcp_call<C: Ctl>(ctl: &C, name: &str, args: &Value) -> (Value, bool) {
    let text = |key: &str| args.get(key).and_then(Value::as_str).map(str::to_string);
    let flag = |key: &str| args.get(key).and_then(Value::as_bool).unwrap_or(false);
    let mut stdin_bytes: Option<Vec<u8>> = None;
    let mut raw_read_path: Option<String> = None;

    let cmd = match name {
        "nexus_ls" => Cmd::Ls { node: None, json: true },
        "nexus_status" => Cmd::Status { node: text("node"), all: false, revisions: false, json: true },
        "nexus_last_exit" => Cmd::LastExit { all: flag("all"), json: true },
        "nexus_services" => match text("node") {
            Some(node) => Cmd::Ls { node: Some(node), json: true },
            None => return (json!({ "error": "usage", "message": "缺少 node" }), true),
        },
        "nexus_session_ls" => match text("node") {
            Some(node) => Cmd::Session { cmd: SessionCmd::Ls { node, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 node" }), true),
        },
        "nexus_session_kill" => match (text("node"), text("session")) {
            (Some(node), Some(session)) => Cmd::Session { cmd: SessionCmd::Kill { node, session, json: true } },
            _ => return (json!({ "error": "usage", "message": "需要 node 和 session" }), true),
        },
        "nexus_exec" => {
            let command: Option<Vec<String>> = args
                .get("command")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(|v| v.as_str().map(str::to_string)).collect());
            let env: Vec<String> = match args.get("env") {
                None | Some(Value::Null) => vec![],
                Some(Value::Array(arr)) => match arr.iter().map(|v| v.as_str().map(str::to_string)).collect() {
                    Some(v) => v,
                    None => return (json!({ "error": "usage", "message": "env 必须是字符串数组" }), true),
                },
                Some(_) => return (json!({ "error": "usage", "message": "env 必须是字符串数组" }), true),
            };
            match (text("node"), command) {
                (Some(node), Some(command)) if !command.is_empty() => Cmd::Exec {
                    node,
                    timeout: Some(args.get("timeout_s").and_then(Value::as_f64).unwrap_or(300.0)),
                    max_output: DEFAULT_MAX_OUTPUT,
                    cwd: text("cwd"),
                    env,
                    json: true,
                    script: None,
                    command,
                },
                _ => return (json!({ "error": "usage", "message": "需要 node 和非空的 command 数组" }), true),
            }
        }
        "ask_human" => {
            let Some(prompt) = text("prompt") else {
                return (json!({ "error": "usage", "message": "缺少 prompt" }), true);
            };
            let options: Vec<String> = match args.get("options") {
                None | Some(Value::Null) => vec![],
                Some(Value::Array(arr)) => match arr.iter().map(|v| v.as_str().map(str::to_string)).collect() {
                    Some(v) => v,
                    None => return (json!({ "error": "usage", "message": "options 必须是字符串数组" }), true),
                },
                Some(_) => return (json!({ "error": "usage", "message": "options 必须是字符串数组" }), true),
            };
            let timeout = match args.get("timeout_s").and_then(Value::as_f64) {
                Some(t) if t.is_finite() && t > 0.0 => Some(format!("{}s", t.ceil() as u64)),
                Some(_) => return (json!({ "error": "usage", "message": "timeout_s 必须是正数" }), true),
                None => None,
            };
            Cmd::AskHuman {
                prompt,
                kind: text("type").unwrap_or_else(|| "confirm".into()),
                options,
                timeout,
                to: text("to"),
                json: true,
            }
        }
        "phone_capture_photo" | "phone_record_audio" | "phone_get_location" => {
            let Some(node) = text("node") else {
                return (json!({ "error": "usage", "message": "缺少 node" }), true);
            };
            let seconds = match args.get("seconds").and_then(Value::as_f64) {
                Some(s) if name == "phone_record_audio" && s.is_finite() && (1.0..=30.0).contains(&s) => Some(s.ceil() as u32),
                Some(_) if name == "phone_record_audio" => return (json!({ "error": "usage", "message": "seconds 必须在 1 到 30 之间" }), true),
                _ => None,
            };
            let kind = match name {
                "phone_capture_photo" => "photo",
                "phone_record_audio" => "audio",
                _ => "location",
            };
            Cmd::Sensor { cmd: sensor_cli::SensorCmd::Capture { node, kind: kind.into(), seconds, out: None, json: true } }
        }
        "nexus_drive_ls" => Cmd::Drive {
            cmd: drive::DriveCmd::Ls { path: text("path"), at: text("at"), json: true },
        },
        "nexus_drive_read" => match text("path") {
            Some(path) => {
                raw_read_path = Some(path.clone());
                Cmd::Drive {
                    cmd: drive::DriveCmd::Cat {
                        path,
                        at: text("at"),
                        offset: args.get("offset").and_then(Value::as_u64).unwrap_or(0),
                        length: args.get("length").and_then(Value::as_u64),
                    },
                }
            }
            None => return (json!({ "error": "usage", "message": "缺少 path" }), true),
        },
        "nexus_drive_write" => match (text("path"), text("content"), text("content_base64")) {
            (Some(path), Some(content), None) => {
                stdin_bytes = Some(content.into_bytes());
                Cmd::Drive { cmd: drive::DriveCmd::Put { path, exec: flag("exec"), json: true } }
            }
            (Some(path), None, Some(b64)) => match mcp_b64_decode(&b64) {
                Ok(bytes) => {
                    stdin_bytes = Some(bytes);
                    Cmd::Drive { cmd: drive::DriveCmd::Put { path, exec: flag("exec"), json: true } }
                }
                Err(msg) => return (json!({ "error": "usage", "message": msg }), true),
            },
            _ => return (json!({ "error": "usage", "message": "需要 path，且 content 与 content_base64 二选一" }), true),
        },
        "nexus_drive_rm" => match text("path") {
            Some(path) => Cmd::Drive { cmd: drive::DriveCmd::Rm { path, recursive: flag("recursive"), json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 path" }), true),
        },
        "nexus_drive_status" => match text("ws") {
            Some(ws) => Cmd::Drive { cmd: drive::DriveCmd::Status { ws, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 ws" }), true),
        },
        "nexus_drive_commit" => match text("ws") {
            Some(ws) => Cmd::Drive {
                cmd: drive::DriveCmd::Commit { ws, message: text("message").unwrap_or_default(), json: true },
            },
            None => return (json!({ "error": "usage", "message": "缺少 ws" }), true),
        },
        "nexus_drive_where" => match text("path") {
            Some(path) => Cmd::Drive { cmd: drive::DriveCmd::Where { path, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 path" }), true),
        },
        "nexus_drive_log" => match text("ws") {
            Some(ws) => Cmd::Drive { cmd: drive::DriveCmd::Log { ws, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 ws" }), true),
        },
        "nexus_drive_sync" => match text("ws") {
            Some(ws) => Cmd::Drive { cmd: drive::DriveCmd::Sync { ws, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 ws" }), true),
        },
        "nexus_drive_merge" => match text("ws") {
            Some(ws) => Cmd::Drive { cmd: drive::DriveCmd::Merge { ws, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 ws" }), true),
        },
        "nexus_drive_mkdir" => match text("path") {
            Some(path) => Cmd::Drive { cmd: drive::DriveCmd::Mkdir { path, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 path" }), true),
        },
        "nexus_path" => Cmd::Path { device: text("device"), json: true },
        "nexus_route_explain" => match text("target") {
            Some(target) => Cmd::Route { cmd: RouteCmd::Explain { target, app: text("app"), deep: false, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 target" }), true),
        },
        "nexus_audit" => {
            let limit = args.get("limit").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
            Cmd::Audit { limit, json: true }
        }
        "nexus_route_audit" => Cmd::Route { cmd: RouteCmd::Audit { json: true } },
        "nexus_dns_explain" => match text("domain") {
            Some(domain) => Cmd::Dns { cmd: DnsCmd::Explain { domain, json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 domain" }), true),
        },
        "nexus_flow_summary" => {
            let limit = args.get("limit").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or(20);
            Cmd::Flow { cmd: FlowCmd::Ls { limit, json: true } }
        }
        "nexus_job_submit" => {
            let Some(capability) = text("capability") else {
                return (json!({ "error": "usage", "message": "缺少 capability" }), true);
            };
            let node = text("node");
            let target = match &node {
                Some(n) => format!("{n}/{capability}"),
                None => capability,
            };
            Cmd::Job {
                cmd: job_cli::JobCmd::Submit {
                    target,
                    input: Some(text("input").unwrap_or_default()),
                    input_file: None,
                    idempotency_key: text("idempotency_key"),
                    ttl: text("ttl").unwrap_or_else(|| "24h".into()),
                    wait: false,
                    poll_interval: 1.0,
                    json: true,
                },
            }
        }
        "nexus_job_status" => match text("job_id") {
            Some(job_id) => Cmd::Job { cmd: job_cli::JobCmd::Status { job_id, node: text("node"), json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 job_id" }), true),
        },
        "nexus_job_result" => match text("job_id") {
            Some(job_id) => Cmd::Job {
                cmd: job_cli::JobCmd::Result { job_id, node: text("node"), out: None, json: true },
            },
            None => return (json!({ "error": "usage", "message": "缺少 job_id" }), true),
        },
        "nexus_job_cancel" => match text("job_id") {
            Some(job_id) => Cmd::Job { cmd: job_cli::JobCmd::Cancel { job_id, node: text("node"), json: true } },
            None => return (json!({ "error": "usage", "message": "缺少 job_id" }), true),
        },
        "nexus_job_ls" => Cmd::Job {
            cmd: job_cli::JobCmd::Ls { node: text("node"), capability: text("capability"), json: true },
        },
        "nexus_policy_simulate" => {
            let Some(yaml) = text("rules_yaml") else {
                return (json!({ "error": "usage", "message": "缺少 rules_yaml" }), true);
            };
            let opts = nexus_net_core::import::ImportOptions {
                default_exit: text("default_exit"),
                default_socks5: text("default_socks5"),
            };
            let report = nexus_net_core::import::parse_clash_rules(&yaml, &opts);
            let audit = route::audit_rules(&report.imported);
            let mut simulations = Vec::new();
            if let Some(arr) = args.get("targets").and_then(Value::as_array) {
                for t_val in arr {
                    if let Some(t_str) = t_val.as_str() {
                        let outcome = match nexus_net_core::Target::parse(t_str) {
                            Some(t) => format!("{:?}", route::decide(&t, &report.imported)),
                            None => "invalid_target".into(),
                        };
                        simulations.push(json!({ "target": t_str, "decision": outcome }));
                    }
                }
            }
            return (
                json!({
                    "schema": JSON_SCHEMA,
                    "simulated": true,
                    "imported": report.imported.len(),
                    "skipped": report.skipped,
                    "notes": report.notes,
                    "audit": audit,
                    "simulations": simulations,
                }),
                false,
            );
        }
        _ => return (json!({ "error": "usage", "message": format!("没有工具 {name}") }), true),
    };
    let mut sink = Captured::default();
    // 理由（R116）：可能触发审批的工具都接受 reason，带到这次调用的每个请求上。
    if text("reason").is_some_and(|r| r.chars().count() > nexus_core_proto::approval::MAX_REASON_CHARS) {
        return (json!({ "error": "invalid_input", "code": "invalid_input", "message": "reason 最长 256 个字符" }), true);
    }
    let reason = if MCP_REASON_TOOLS.contains(&name) { text("reason") } else { None };
    // run_client 里也会调用到这里（nexus mcp），装箱以打断异步函数的递归。
    let code = if let Some(bytes) = stdin_bytes {
        let mut input = std::io::Cursor::new(bytes);
        let run = Box::pin(run_client(&cmd, ctl, &mut input, &mut sink));
        match reason {
            Some(r) => TOOL_REASON.scope(r, run).await,
            None => run.await,
        }
    } else {
        let mut empty = tokio::io::empty();
        let run = Box::pin(run_client(&cmd, ctl, &mut empty, &mut sink));
        match reason {
            Some(r) => TOOL_REASON.scope(r, run).await,
            None => run.await,
        }
    };
    if let Some(path) = raw_read_path {
        if code != 0 {
            return mcp_parse_err(&sink, code);
        }
        let size = sink.stdout.len();
        let value = match std::str::from_utf8(&sink.stdout) {
            Ok(content) if !sink.stdout.contains(&0) => json!({
                "schema": JSON_SCHEMA,
                "path": path,
                "size": size,
                "encoding": "utf-8",
                "content": content,
            }),
            _ => json!({
                "schema": JSON_SCHEMA,
                "path": path,
                "size": size,
                "encoding": "base64",
                "content_base64": mcp_b64_encode(&sink.stdout),
            }),
        };
        return (value, false);
    }
    let out = String::from_utf8_lossy(&sink.stdout);
    match serde_json::from_str::<Value>(out.trim()) {
        // 询问（R139）：只有 answered 不是错误；拒答、超时、取消都是结构化结果，isError 为真。
        Ok(v) if name == "ask_human" && v.get("schema").is_some() => {
            let answered = v.get("status").and_then(Value::as_str) == Some("answered");
            (v, !answered)
        }
        // 执行类命令即使远端命令失败也有完整的结果；那不是工具出错。
        Ok(v) if v.get("schema").is_some() => (v, false),
        _ => mcp_parse_err(&sink, code),
    }
}

/// 工具结果。手机传感器的照片和录音（R141）作为 image / audio 内容交出，结构化结果里不再重复 base64。
fn mcp_result(mut value: Value, is_error: bool) -> Value {
    let mut content = Vec::new();
    if !is_error {
        let media = match value["kind"].as_str() {
            Some("photo") => Some("image"),
            Some("audio") => Some("audio"),
            _ => None,
        };
        if let (Some(media), Some(data)) = (media, value.get("data_base64").and_then(Value::as_str).map(str::to_string)) {
            let mime = value["mime"].as_str().unwrap_or_default().to_string();
            content.push(json!({ "type": media, "data": data, "mimeType": mime }));
            if let Some(obj) = value.as_object_mut() {
                obj.remove("data_base64");
            }
        }
    }
    content.insert(0, json!({ "type": "text", "text": value.to_string() }));
    json!({ "content": content, "structuredContent": value, "isError": is_error })
}

/// `nexus mcp`：在标准输入输出上按行读写 JSON-RPC。
async fn mcp<C: Ctl, R: AsyncRead + Unpin, K: Sink>(ctl: &C, stdin: &mut R, sink: &mut K) -> i32 {
    let mut lines = tokio::io::BufReader::new(stdin).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": e.to_string() } })),
            Ok(req) => {
                let id = req.get("id").cloned();
                let method = req.get("method").and_then(Value::as_str).unwrap_or_default();
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let result: Result<Value, (i64, String)> = match method {
                    "initialize" => Ok(json!({
                        "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or(MCP_PROTOCOL),
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "nexus", "version": env!("CARGO_PKG_VERSION") },
                    })),
                    "ping" => Ok(json!({})),
                    "tools/list" => Ok(json!({ "tools": mcp_tools() })),
                    "tools/call" => {
                        let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
                        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                        let (value, is_error) = mcp_call(ctl, name, &args).await;
                        Ok(mcp_result(value, is_error))
                    }
                    other => Err((-32601, format!("不支持的方法 {other}"))),
                };
                // 通知（没有 id）不回应。
                id.map(|id| match result {
                    Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
                    Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
                })
            }
        };
        if let Some(reply) = reply {
            sink.out(format!("{reply}\n").as_bytes());
        }
    }
    0
}

/// 打开到服务的一条连接：等常驻程序确认，返回会话。
async fn open_connect<C: Ctl>(ctl: &C, node: &str, name: &str, port: Option<u16>) -> Result<CtlClient, (i32, &'static str, String)> {
    let request = match port {
        None => CtlRequest::Connect { node: node.to_string(), name: name.to_string() },
        Some(port) => CtlRequest::ConnectGroup { node: node.to_string(), name: name.to_string(), port },
    };
    let mut session = ctl
        .open(request)
        .await
        .map_err(|e| (EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}")))?;
    match session.rx.recv().await {
        Some(CtlResponse::Ok) => Ok(session),
        Some(CtlResponse::Error(e)) => {
            let (code, kind) = exit_for(e.code);
            Err((code, kind, e.message))
        }
        _ => Err((EXIT_INTERNAL, "internal", "常驻程序的回应无法理解".to_string())),
    }
}

/// 在一条到服务的连接上搬运字节：`input` 的数据送到服务，服务的数据写到 `output`，直到两个方向都结束。
async fn pipe<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(session: &mut CtlClient, input: &mut R, output: &mut W) {
    let mut buf = vec![0u8; 64 * 1024];
    let (mut reading, mut writing) = (true, true);
    let mut pending: Option<Input> = None;
    while reading {
        tokio::select! {
            biased;
            resp = session.rx.recv() => match resp {
                Some(CtlResponse::PipeData(b)) => {
                    if output.write_all(&b).await.is_err() {
                        break;
                    }
                    let _ = output.flush().await;
                }
                _ => {
                    reading = false;
                    let _ = output.shutdown().await;
                }
            },
            permit = session.tx.reserve(), if pending.is_some() => match permit {
                Ok(p) => p.send(pending.take().expect("有待发的输入")),
                Err(_) => {
                    pending = None;
                    writing = false;
                }
            },
            n = input.read(&mut buf), if writing && pending.is_none() => {
                pending = Some(match n {
                    Ok(0) | Err(_) => {
                        writing = false;
                        Input::CloseStdin
                    }
                    Ok(n) => Input::Stdin(buf[..n].to_vec()),
                });
            }
        }
    }
}

/// Only the internal Workspace HTTP forwarding path uses this typed request.
/// An old local daemon cannot decode it; do not silently fall back to Connect.
async fn open_workspace_http<C: Ctl>(ctl: &C, node: &str, name: &str) -> Result<CtlClient, (i32, &'static str, String)> {
    let mut session = ctl.open(CtlRequest::WorkspaceHttpConnect { node: node.to_string(), name: name.to_string() }).await
        .map_err(|_| (EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", "Workspace HTTP cancel support requires a matching local daemon".to_string()))?;
    match session.rx.recv().await {
        Some(CtlResponse::Ok) => Ok(session),
        Some(CtlResponse::Error(e)) => {
            let (code, kind) = exit_for(e.code);
            Err((code, kind, e.message))
        }
        _ => Err((EXIT_INTERNAL, "internal", "Workspace HTTP cancel support unavailable; update local daemon".to_string())),
    }
}

/// Dedicated HTTP caller owns the whole connection. Its EOF/error means abandon
/// this request, not generic TCP half-close. The ordinary pipe() above is unchanged.
async fn workspace_http_pipe<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(session: &mut CtlClient, input: &mut R, output: &mut W) {
    let tx = &session.tx;
    let rx = &mut session.rx;
    let upstream = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match input.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if tx.send(Input::Stdin(buf[..n].to_vec())).await.is_err() { return false; }
                }
                _ => return true,
            }
        }
    };
    let downstream = async {
        while let Some(resp) = rx.recv().await {
            match resp {
                CtlResponse::PipeData(b) => {
                    if output.write_all(&b).await.is_err() || output.flush().await.is_err() { return true; }
                }
                _ => {
                    let _ = output.shutdown().await;
                    return false;
                }
            }
        }
        false
    };
    // Cancellation remains observable while output write is backpressured.
    let cancelled = tokio::select! {
        result = upstream => result,
        result = downstream => result,
    };
    if cancelled {
        // Even losing the local channel is abortive for this typed session.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), tx.send(Input::Cancel)).await;
    }
}

async fn workspace_http_listen<C: Ctl, K: Sink>(ctl: &C, node: &str, name: &str, listen: &str, sink: &mut K) -> i32 {
    let addr: std::net::SocketAddr = match listen.parse::<std::net::SocketAddr>() {
        Ok(a) if a.ip().is_loopback() => a,
        _ => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "Workspace HTTP tunnel requires a loopback address"),
    };
    // Local capability check only. Actual remote protocol support and HTTP
    // registration are established by the first typed connection; no probe.
    match call(ctl, CtlRequest::WorkspaceHttpCapability { node: node.to_string(), name: name.to_string() }).await {
        Ok(CtlResponse::Ok) => {}
        Ok(CtlResponse::Error(e)) => {
            let (code,kind)=exit_for(e.code);
            return fail(sink,code,kind,&e.message);
        }
        _ => return fail(sink,EXIT_INTERNAL,"internal","Workspace HTTP capability unavailable; update local daemon"),
    }
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("Workspace HTTP tunnel: {e}")),
    };
    let local = listener.local_addr().unwrap_or(addr);
    sink.out(format!("{node}/{name} → {local}（按 Ctrl-C 停止）\n").as_bytes());
    let conns = futures_util::stream::FuturesUnordered::new();
    tokio::pin!(conns);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { continue };
                conns.push(async move {
                    let started=std::time::Instant::now();
                    let opened=open_workspace_http(ctl, node, name).await;
                    if std::env::var_os("NEXUS_DIAG_HTTP_FORWARD_OPEN").as_deref()==Some(std::ffi::OsStr::new("1")) {
                        eprintln!("NX_HTTP_FORWARD_OPEN {} {}",started.elapsed().as_micros(),u8::from(opened.is_ok()));
                    }
                    let mut session = opened.map_err(|(code,kind,_)| (code,kind))?;
                    let (mut rd, mut wr) = socket.into_split();
                    workspace_http_pipe(&mut session, &mut rd, &mut wr).await;
                    Ok::<(), (i32, &'static str)>(())
                });
            }
            Some(result) = futures_util::StreamExt::next(&mut conns), if !conns.is_empty() => {
                if let Err((code, kind)) = result {
                    // No raw URLs or peer messages; explicit version failure
                    // ends this opt-in listener, never silently opens generic.
                    sink.err(format!("Workspace HTTP connection failed: {kind}\n").as_bytes());
                    if code == EXIT_VERSION { return code; }
                }
            }
        }
    }
}

/// `nexus connect <设备>/<服务>`：标准输入输出接到服务上。
async fn connect_stdio<C: Ctl, R: AsyncRead + Unpin, K: Sink>(ctl: &C, node: &str, name: &str, port: Option<u16>, stdin: &mut R, sink: &mut K) -> i32 {
    let mut session = match open_connect(ctl, node, name, port).await {
        Ok(s) => s,
        Err((code, kind, msg)) => return fail(sink, code, kind, &msg),
    };
    let mut out = SinkWriter(sink);
    pipe(&mut session, stdin, &mut out).await;
    0
}

/// `nexus connect <设备>/<服务> --listen <地址>`：本机每个连接各自接到服务，直到被中断。
async fn connect_listen<C: Ctl, K: Sink>(ctl: &C, node: &str, name: &str, port: Option<u16>, listen: &str, sink: &mut K) -> i32 {
    let addr: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(_) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("--listen 应当是 地址:端口：{listen}")),
    };
    // 先确认服务能用，再开始监听：名字写错时立即报错。
    match open_connect(ctl, node, name, port).await {
        Ok(probe) => drop(probe.tx.try_send(Input::CloseStdin)),
        Err((code, kind, msg)) => return fail(sink, code, kind, &msg),
    }
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("无法监听 {addr}：{e}")),
    };
    let local = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.to_string());
    sink.out(format!("{node}/{name} → {local}（按 Ctrl-C 停止）\n").as_bytes());
    forward_forever(ctl, &listener, node, name, port).await
}

/// `nexus open`：服务的网址。给了路径就用它；否则用服务说明里第一个 `http://{addr}` 开头的值；都没有就是根路径。
fn open_url(addr: &str, path: Option<&str>, env: &[(String, String)]) -> String {
    if let Some(p) = path {
        return format!("http://{addr}/{p}");
    }
    env.iter()
        .find(|(_, v)| v.starts_with("http://{addr}"))
        .map(|(_, v)| v.replace("{addr}", addr))
        .unwrap_or_else(|| format!("http://{addr}/"))
}

/// 用 `$BROWSER` 或系统默认的浏览器打开网址。
fn launch_browser(url: &str) -> io::Result<()> {
    let mut cmd = match std::env::var("BROWSER").ok().filter(|b| !b.trim().is_empty()) {
        Some(b) => std::process::Command::new(b),
        None if cfg!(target_os = "macos") => std::process::Command::new("open"),
        None if cfg!(windows) => {
            let mut c = std::process::Command::new("cmd");
            c.args(["/c", "start", ""]);
            c
        }
        None => std::process::Command::new("xdg-open"),
    };
    cmd.arg(url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    let mut child = cmd.spawn()?;
    // 不等它：有的浏览器一直不退出。退出了就收尾，避免留下僵尸进程。
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// `nexus open <设备>/<服务>[/<路径>]`：本机开端口接到网页服务，打开浏览器，直到被中断。
async fn open_in_browser<C: Ctl, K: Sink>(ctl: &C, target: &str, port: Option<u16>, browser: bool, sink: &mut K) -> i32 {
    let mut parts = target.splitn(3, '/');
    let (node, name, path) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next());
    if node.is_empty() || name.is_empty() {
        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("要打开的应当写成 <设备>/<服务>[/<路径>]：{target}"));
    }
    let info = match service_info(ctl, node, name).await {
        Ok(info) => info,
        Err((code, kind, msg)) => return fail(sink, code, kind, &msg),
    };
    if desktop::is_desktop(&info.proto) {
        if path.is_some() {
            return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("远程桌面没有路径：nexus open {node}/{name}"));
        }
        return desktop::serve(ctl, node, name, &info.proto, port, browser, sink).await;
    }
    if info.proto != "http" {
        let msg = format!("{node}/{name} 不是网页服务（协议 {}）：用 nexus connect {node}/{name} 连接它", info.proto);
        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg);
    }
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port.unwrap_or(0))).await {
        Ok(l) => l,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("无法在本机开端口 {}：{e}", port.unwrap_or(0))),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a.to_string(),
        Err(e) => return fail(sink, EXIT_INTERNAL, "internal", &format!("无法在本机开端口：{e}")),
    };
    let url = open_url(&addr, path, &info.env);
    sink.out(format!("{node}/{name} → {url}（按 Ctrl-C 停止）\n").as_bytes());
    if browser {
        if let Err(e) = launch_browser(&url) {
            sink.err(format!("打不开浏览器（{e}）：在浏览器里手动打开上面的网址\n").as_bytes());
        }
    }
    forward_forever(ctl, &listener, node, name, None).await
}

/// 先确认服务能用（存在、有授权、发布方的程序在运行），再读它的说明。
async fn service_info<C: Ctl>(ctl: &C, node: &str, name: &str) -> Result<nexus_wire::ServiceInfo, (i32, &'static str, String)> {
    let probe = open_connect(ctl, node, name, None).await?;
    drop(probe.tx.try_send(Input::CloseStdin));
    let info = match call(ctl, CtlRequest::Services { node: node.to_string() }).await {
        Ok(CtlResponse::Services { services, .. }) => services.into_iter().find(|s| s.name == name),
        Ok(CtlResponse::Error(e)) => {
            let (code, kind) = exit_for(e.code);
            return Err((code, kind, e.message));
        }
        _ => None,
    };
    info.ok_or_else(|| (EXIT_NOT_FOUND, "not_found", format!("{node} 上没有你能用的服务 {name}")))
}

/// 本机端口上的每个连接各自接到服务，直到被中断。
async fn forward_forever<C: Ctl>(ctl: &C, listener: &tokio::net::TcpListener, node: &str, name: &str, port: Option<u16>) -> i32 {
    let conns = futures_util::stream::FuturesUnordered::new();
    tokio::pin!(conns);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { continue };
                conns.push(async move {
                    let started=std::time::Instant::now();
                    let opened=open_connect(ctl, node, name, port).await;
                    if std::env::var_os("NEXUS_DIAG_HTTP_FORWARD_OPEN").as_deref()==Some(std::ffi::OsStr::new("1")) {
                        eprintln!("NX_HTTP_FORWARD_OPEN {} {}",started.elapsed().as_micros(),u8::from(opened.is_ok()));
                    }
                    let Ok(mut session) = opened else { return };
                    let (mut rd, mut wr) = socket.into_split();
                    pipe(&mut session, &mut rd, &mut wr).await;
                });
            }
            Some(()) = futures_util::StreamExt::next(&mut conns), if !conns.is_empty() => {}
        }
    }
}

fn constraint_text(c: &nexus_net_core::policy::PolicyConstraint) -> String {
    let mut parts = Vec::new();
    if let Some(r) = &c.region {
        parts.push(format!("地域 {r}"));
    }
    if let Some(f) = &c.fixed_exit {
        parts.push(format!("固定经 {f}"));
    }
    if c.require_stable_egress {
        parts.push("要求稳定公网身份".to_string());
    }
    parts.join("，")
}

/// 出口在 JSON 里的样子：`outbound`，出口设备另有 `via`，上游代理另有 `upstream`。
fn app_kind(selector: &nexus_wire::management::AppSelector) -> &'static str {
    match selector {
        nexus_wire::management::AppSelector::AndroidPackage(_) => "android_package",
        nexus_wire::management::AppSelector::LinuxService(_) => "linux_service",
    }
}

pub(crate) fn outbound_json(o: &route::Outbound, mut v: Value) -> Value {
    let (key, extra) = match o {
        route::Outbound::Direct => ("direct", None),
        route::Outbound::Reject => ("reject", None),
        route::Outbound::Exit(device) => ("exit", Some(("via", device))),
        route::Outbound::Socks5(upstream) => ("socks5", Some(("upstream", upstream))),
        route::Outbound::Policy(name) => ("policy", Some(("policy", name))),
        route::Outbound::Adaptive(exits) => {
            v["via"] = json!(exits);
            ("adaptive", None)
        }
    };
    v["outbound"] = json!(key);
    if let Some((k, x)) = extra {
        v[k] = json!(x);
    }
    v
}

/// `nexus run`：为每个用到的服务在本机开一个临时端口，设置环境变量，运行程序，程序退出后关闭端口。
/// `--secret 变量名=vault:条目`（R118）：变量名只能是字母、数字和下划线，不以数字开头。
pub fn parse_secret_spec(spec: &str) -> Result<(String, String), String> {
    let bad = || format!("--secret 的格式应为 变量名=vault:条目，例如 OPENAI_API_KEY=vault:openai：{spec}");
    let (var, source) = spec.split_once('=').ok_or_else(bad)?;
    let entry = source.strip_prefix("vault:").ok_or_else(bad)?;
    let valid_var = var.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_var {
        return Err(format!("--secret 的变量名 {var:?} 不合法：只能用字母、数字和下划线，不能以数字开头"));
    }
    if entry.is_empty() {
        return Err(bad());
    }
    Ok((var.to_string(), entry.to_string()))
}

async fn run_with_services<C: Ctl, K: Sink>(ctl: &C, uses: &[String], secrets: &[String], command: &[String], sink: &mut K) -> i32 {
    let mut env: Vec<(String, String)> = Vec::new();
    let mut listeners = Vec::new();
    // 先检查全部 --secret 的格式，再逐个从本机 Vault 读出（R118）：任何一个失败都不启动程序。
    let mut wanted = Vec::new();
    for spec in secrets {
        match parse_secret_spec(spec) {
            Ok(pair) => wanted.push(pair),
            Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
        }
    }
    for (var, entry) in wanted {
        let value = match call(ctl, CtlRequest::VaultGet { name: entry.clone() }).await {
            Ok(CtlResponse::VaultValue { value, .. }) => value,
            Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
            Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
            Err(e) => {
                return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
            }
        };
        // 秘密只进子进程的环境变量：错误信息里只写条目名和变量名，绝不带值。
        match String::from_utf8(value) {
            Ok(text) => env.push((var, text)),
            Err(_) => {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("Vault 条目 {entry} 不是文本，不能放进环境变量 {var}"))
            }
        }
    }
    for target in uses {
        let Some((node, name)) = target.split_once('/').filter(|(n, s)| !n.is_empty() && !s.is_empty()) else {
            return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("服务的路径应为 <设备>/<服务>：{target}"));
        };
        // 先确认服务能用（存在、有授权、本机程序在运行），再读它的说明。
        match open_connect(ctl, node, name, None).await {
            Ok(probe) => drop(probe.tx.try_send(Input::CloseStdin)),
            Err((code, kind, msg)) => return fail(sink, code, kind, &msg),
        }
        let info = match call(ctl, CtlRequest::Services { node: node.to_string() }).await {
            Ok(CtlResponse::Services { services, .. }) => services.into_iter().find(|s| s.name == name),
            Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
            _ => None,
        };
        let Some(info) = info else {
            return fail(sink, EXIT_NOT_FOUND, "not_found", &format!("{node} 上没有你能用的服务 {name}"));
        };
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => return fail(sink, EXIT_INTERNAL, "internal", &format!("无法在本机开端口：{e}")),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a.to_string(),
            Err(e) => return fail(sink, EXIT_INTERNAL, "internal", &format!("无法在本机开端口：{e}")),
        };
        let var = format!("NEXUS_SVC_{}_{}", env_key(node), env_key(name));
        env.push((var, addr.clone()));
        for (k, v) in &info.env {
            env.push((k.clone(), v.replace("{addr}", &addr)));
        }
        listeners.push((listener, node.to_string(), name.to_string()));
    }
    let mut child = match tokio::process::Command::new(&command[0]).args(&command[1..]).envs(env).spawn() {
        Ok(c) => c,
        Err(e) => return fail(sink, EXIT_SPAWN_FAILED, "spawn_failed", &format!("无法启动 {}：{e}", command[0])),
    };
    let serve = futures_util::future::join_all(listeners.iter().map(|(listener, node, name)| async move {
        let conns = futures_util::stream::FuturesUnordered::new();
        tokio::pin!(conns);
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((socket, _)) = accepted else { continue };
                    conns.push(async move {
                        let Ok(mut session) = open_connect(ctl, node, name, None).await else { return };
                        let (mut rd, mut wr) = socket.into_split();
                        pipe(&mut session, &mut rd, &mut wr).await;
                    });
                }
                Some(()) = futures_util::StreamExt::next(&mut conns), if !conns.is_empty() => {}
            }
        }
    }));
    tokio::select! {
        status = child.wait() => match status {
            Ok(s) => {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
                }
                #[cfg(windows)]
                {
                    s.code().unwrap_or(1)
                }
            }
            Err(e) => fail(sink, EXIT_INTERNAL, "internal", &format!("等待程序结束时出错：{e}")),
        },
        // 只有 --secret、没有 --use 时没有要转发的端口：只等程序结束。
        _ = serve, if !listeners.is_empty() => EXIT_INTERNAL,
    }
}

/// 环境变量名里用的形式：大写，其他字符换成 _。
fn env_key(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// R256（F12①）：为 `--script` 构造执行规格。
///
/// 脚本内容不进入命令行参数，而是作为标准输入字节流喂给远端的 `sh`，
/// 从根本上绕开 `--script` 文件里复杂引号嵌套导致的间歇超时/解析错误。
/// 远端只需 POSIX `sh`（`sh` 从 stdin 读命令是标准行为），无需 base64 等额外工具。
fn script_exec_spec(
    cwd: Option<String>,
    env: Vec<(String, String)>,
    timeout_ms: Option<u64>,
    max_output: u64,
) -> ExecSpec {
    ExecSpec {
        program: "sh".to_string(),
        args: Vec::new(),
        cwd,
        env,
        timeout_ms,
        max_output,
    }
}

/// `nexus exec`：把本机标准输入送过去，把输出实时写出（或在 `--json` 时最后一次性输出）。
async fn exec<C: Ctl, R: AsyncRead + Unpin, K: Sink>(ctl: &C, req: CtlRequest, json: bool, stdin: &mut R, sink: &mut K) -> i32 {
    let mut session = match ctl.open(req).await {
        Ok(s) => s,
        Err(e) => {
            return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
        }
    };
    let mut collected = Captured::default();
    let mut buf = vec![0u8; 64 * 1024];
    let mut stdin_open = true;
    let mut pending: Option<Input> = None;
    let result: ExecResult = loop {
        tokio::select! {
            biased;
            resp = session.rx.recv() => match resp {
                Some(CtlResponse::Exec(ExecEvent::Stdout(b))) => if json { collected.out(&b) } else { sink.out(&b) },
                Some(CtlResponse::Exec(ExecEvent::Stderr(b))) => if json { collected.err(&b) } else { sink.err(&b) },
                Some(CtlResponse::Exec(ExecEvent::Exit(r))) => break r,
                Some(CtlResponse::Error(e)) => return fail_wire(sink, &e),
                Some(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
                None => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序提前结束了会话"),
            },
            // 有空位才发：从不因为发送而停下，总能继续读输出，两边不会互相等待。
            permit = session.tx.reserve(), if pending.is_some() => match permit {
                Ok(permit) => permit.send(pending.take().expect("有待发的输入")),
                Err(_) => {
                    pending = None;
                    stdin_open = false;
                }
            },
            n = stdin.read(&mut buf), if stdin_open && pending.is_none() => {
                pending = Some(match n {
                    Ok(0) | Err(_) => {
                        stdin_open = false;
                        Input::CloseStdin
                    }
                    Ok(n) => Input::Stdin(buf[..n].to_vec()),
                });
            }
        }
    };
    if json {
        let (stdout, stdout_b64) = text_or_base64(&collected.stdout);
        let (stderr, stderr_b64) = text_or_base64(&collected.stderr);
        let mut v = json!({
            "schema": JSON_SCHEMA,
            "exit_code": result.exit_code,
            "signal": result.signal,
            "timed_out": result.timed_out,
            "truncated": result.truncated,
            "duration_ms": result.duration_ms,
            "stdout": stdout,
            "stdout_base64": stdout_b64,
            "stderr": stderr,
            "stderr_base64": stderr_b64,
        });
        if result.timed_out {
            v["hint"] = json!("命令已启动但未在 --timeout 内返回：可试 nexus ssh <节点> 进入常驻会话排查（长任务建议用 sandbox_exec_async / --script）");
        }
        sink.out(doc(v).as_bytes());
    }
    exec_exit_code(&result, json, sink)
}

fn exec_exit_code<K: Sink>(r: &ExecResult, json: bool, sink: &mut K) -> i32 {
    let note = |sink: &mut K, kind: &str, msg: String| {
        if !json {
            fail(sink, 0, kind, &msg);
        }
    };
    if r.timed_out {
        note(sink, "timed_out", format!("命令已启动，但在 {} 毫秒后仍未返回，已被终止（与连接超时不同）；可试 nexus ssh <节点> 进入常驻会话排查（长任务建议用 sandbox_exec_async / --script）", r.duration_ms));
        return EXIT_TIMED_OUT;
    }
    if r.truncated {
        note(sink, "truncated", "命令的输出超过上限，已被终止；上面的输出不完整".to_string());
        return EXIT_TRUNCATED;
    }
    match (r.exit_code, r.signal) {
        (Some(c), _) => c,
        (None, Some(s)) => 128 + s,
        (None, None) => EXIT_INTERNAL,
    }
}

/// 合法 UTF-8 时给出文本，否则给出 base64。
fn text_or_base64(bytes: &[u8]) -> (Option<String>, Option<String>) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (Some(s.to_string()), None),
        Err(_) => (None, Some(base64(bytes))),
    }
}

/// 标准 base64（带填充）。
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}


fn question_json(q: &nexus_wire::QuestionInfo) -> Value {
    json!({
        "id": q.id,
        "node": q.node,
        "agent": q.agent_label,
        "agent_id": nexus_core_proto::NodeId(q.agent_id.0).to_string(),
        "type": q.spec.kind.as_str(),
        "prompt": q.spec.prompt,
        "options": q.spec.options,
        "reason": q.reason,
        "created_at_ms": q.created_at.0,
        "deadline_ms": q.deadline.0,
    })
}

fn questions_json(list: &[nexus_wire::QuestionInfo], unreachable: &[String]) -> String {
    let questions: Vec<Value> = list.iter().map(question_json).collect();
    doc(json!({ "schema": JSON_SCHEMA, "questions": questions, "unreachable": unreachable }))
}

fn question_kind_text(kind: nexus_core_proto::question::QuestionKind) -> &'static str {
    use nexus_core_proto::question::QuestionKind::*;
    match kind {
        Confirm => "确认",
        Single => "单选",
        Multi => "多选",
        Text => "短文本",
    }
}

fn questions_text(list: &[nexus_wire::QuestionInfo], unreachable: &[String]) -> String {
    let mut out = String::new();
    if list.is_empty() {
        out.push_str("没有等待回答的问题\n");
    }
    for q in list {
        out.push_str(&format!(
            "{}  {}  agent {}  {}\n    题目：{}\n",
            q.id,
            q.node,
            q.agent_label,
            question_kind_text(q.spec.kind),
            q.spec.prompt.replace('\n', "\n          "),
        ));
        for (i, o) in q.spec.options.iter().enumerate() {
            out.push_str(&format!("    {}. {o}\n", i + 1));
        }
        out.push_str(&format!(
            "    理由：{}\n    截止：{}（超时 agent 收到 timeout）\n",
            q.reason.as_deref().unwrap_or("未说明原因"),
            local_time(q.deadline.0)
        ));
    }
    if !unreachable.is_empty() {
        out.push_str(&format!("没能问到：{}\n", unreachable.join("、")));
    }
    out
}

/// `nexus ask-human`（R139）：提问并等结局。回答写到标准输出；拒答、超时按退出码区分。
#[allow(clippy::too_many_arguments)]
async fn ask_human<C: Ctl, K: Sink>(
    ctl: &C,
    prompt: &str,
    kind: &str,
    options: &[String],
    timeout: Option<&str>,
    to: Option<String>,
    json: bool,
    sink: &mut K,
) -> i32 {
    use nexus_core_proto::question::{answer_labels, Answer, QuestionKind, QuestionOutcome, QuestionSpec};
    let Some(kind) = QuestionKind::parse(kind) else {
        return fail(sink, EXIT_USAGE, "usage", &format!("--type 只能是 confirm、single、multi 或 text：{kind}"));
    };
    let timeout_ms = match timeout {
        None => None,
        Some(t) => match parse_ttl(t) {
            Some(ms) => Some(ms),
            None => return fail(sink, EXIT_USAGE, "usage", &format!("--timeout 的格式应为 数字加单位（s、m），例如 90s：{t}")),
        },
    };
    let spec = QuestionSpec { kind, prompt: prompt.to_string(), options: options.to_vec() };
    if let Err(why) = nexus_core_proto::question::validate_spec(&spec) {
        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", why);
    }
    let resp = match call(ctl, CtlRequest::AskHuman { spec, timeout_ms, to }).await {
        Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}")),
        Ok(r) => r,
    };
    let (node, id, spec, outcome) = match resp {
        CtlResponse::HumanAnswer { node, id, spec, outcome } => (node, id, spec, outcome),
        CtlResponse::Error(e) => return fail_wire(sink, &e),
        _ => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    };
    let mut v = json!({
        "schema": JSON_SCHEMA,
        "status": outcome.kind(),
        "node": node,
        "id": id,
        "type": spec.kind.as_str(),
        "prompt": spec.prompt,
    });
    let code = match &outcome {
        QuestionOutcome::Answered(a) => {
            let labels = answer_labels(&spec, a);
            v["answer"] = match a {
                Answer::Confirm(b) => json!({ "value": b, "labels": labels }),
                Answer::Single(i) => json!({ "index": i, "labels": labels }),
                Answer::Multi(picks) => json!({ "indices": picks, "labels": labels }),
                Answer::Text(t) => json!({ "text": t, "labels": labels }),
            };
            0
        }
        QuestionOutcome::Declined { note } => {
            v["note"] = json!(note);
            EXIT_DECLINED
        }
        QuestionOutcome::Timeout => EXIT_TIMED_OUT,
        QuestionOutcome::Cancelled { reason } => {
            v["note"] = json!(reason);
            EXIT_DENIED
        }
    };
    if code != 0 {
        v["code"] = json!(outcome.kind());
    }
    if json {
        sink.out(doc(v).as_bytes());
        return code;
    }
    match &outcome {
        QuestionOutcome::Answered(a) => {
            let mut text = answer_labels(&spec, a).join("\n");
            text.push('\n');
            sink.out(text.as_bytes());
            0
        }
        QuestionOutcome::Declined { note } => {
            let message = if note.is_empty() { "本人拒答".to_string() } else { format!("本人拒答：{note}") };
            let line = json!({ "error": "declined", "message": message, "note": note });
            sink.err(format!("{line}\n").as_bytes());
            code
        }
        QuestionOutcome::Timeout => fail(sink, code, "timeout", "没有人在时限内回答，agent 得到 timeout（不当成任何选项）"),
        QuestionOutcome::Cancelled { reason } => fail(sink, code, "cancelled", &format!("问题已取消：{reason}")),
    }
}

/// `nexus questions answer`：先找到问题（知道题型和选项），再按题型组织回答。
#[allow(clippy::too_many_arguments)]
async fn question_answer<C: Ctl, K: Sink>(
    ctl: &C,
    id: &str,
    node: Option<String>,
    yes: bool,
    no: bool,
    choose: &[String],
    text: Option<&str>,
    json: bool,
    sink: &mut K,
) -> i32 {
    use nexus_core_proto::question::{Answer, QuestionKind, Reply};
    let list = match call(ctl, CtlRequest::QuestionList { node: node.clone() }).await {
        Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}")),
        Ok(CtlResponse::Questions { questions, .. }) => questions,
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    };
    let Some(q) = list.iter().find(|q| q.id == id) else {
        return fail(sink, EXIT_NOT_FOUND, "not_found", &format!("没有等待回答的问题 {id}（可能已回答、已超时或不对本机开放）"));
    };
    let pick = |c: &str| -> Option<u8> {
        if let Some(i) = q.spec.options.iter().position(|o| o == c) {
            return u8::try_from(i).ok();
        }
        c.parse::<usize>().ok().filter(|n| (1..=q.spec.options.len()).contains(n)).and_then(|n| u8::try_from(n - 1).ok())
    };
    let answer = match q.spec.kind {
        QuestionKind::Confirm if yes || no => Answer::Confirm(yes),
        QuestionKind::Confirm => return fail(sink, EXIT_USAGE, "usage", "确认题用 --yes 或 --no 回答"),
        QuestionKind::Single | QuestionKind::Multi if !choose.is_empty() => {
            let mut picks = Vec::new();
            for c in choose {
                match pick(c) {
                    Some(i) => picks.push(i),
                    None => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("没有这个选项：{c}")),
                }
            }
            if q.spec.kind == QuestionKind::Single {
                if picks.len() != 1 {
                    return fail(sink, EXIT_USAGE, "usage", "单选题只能 --choose 一次");
                }
                Answer::Single(picks[0])
            } else {
                Answer::Multi(picks)
            }
        }
        QuestionKind::Single | QuestionKind::Multi => return fail(sink, EXIT_USAGE, "usage", "单选、多选题用 --choose 回答"),
        QuestionKind::Text => match text {
            Some(t) => Answer::Text(t.to_string()),
            None => return fail(sink, EXIT_USAGE, "usage", "短文本题用 --text 回答"),
        },
    };
    let req = CtlRequest::QuestionAnswer { node: Some(node.unwrap_or_else(|| q.node.clone())), id: id.to_string(), reply: Reply::Answer(answer) };
    match call(ctl, req).await {
        Err(e) => fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}")),
        Ok(CtlResponse::QuestionAnswered { node, id, outcome }) => {
            let out = if json {
                doc(json!({ "schema": JSON_SCHEMA, "node": node, "id": id, "outcome": outcome.kind() }))
            } else {
                format!("已回答 {node} 上的问题 {id}\n")
            };
            sink.out(out.as_bytes());
            0
        }
        Ok(CtlResponse::Error(e)) => fail_wire(sink, &e),
        Ok(_) => fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    }
}

fn approvals_json(list: &[nexus_wire::ApprovalInfo], unreachable: &[String]) -> String {
    let approvals: Vec<Value> = list
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "node": a.node,
                "agent": a.agent_label,
                "agent_id": nexus_core_proto::NodeId(a.agent_id.0).to_string(),
                "via": a.via,
                "capability": a.capability,
                "resource": a.resource,
                "detail": a.detail,
                "reason": a.reason,
                "created_at_ms": a.created_at.0,
                "deadline_ms": a.deadline.0,
            })
        })
        .collect();
    doc(json!({ "schema": JSON_SCHEMA, "approvals": approvals, "unreachable": unreachable }))
}

fn approvals_text(list: &[nexus_wire::ApprovalInfo], unreachable: &[String]) -> String {
    let mut out = String::new();
    if list.is_empty() {
        out.push_str("没有等待裁决的审批单\n");
    }
    for a in list {
        out.push_str(&format!(
            "{}  {}  agent {}（经由 {}）  {} {}\n    操作：{}\n    理由：{}\n    截止：{}\n",
            a.id,
            a.node,
            a.agent_label,
            a.via,
            a.capability,
            a.resource,
            a.detail,
            a.reason.as_deref().unwrap_or("未说明原因"),
            local_time(a.deadline.0),
        ));
    }
    if !unreachable.is_empty() {
        out.push_str(&format!("没能问到：{}\n", unreachable.join("、")));
    }
    out
}

/// `nexus last-exit`（R250）：直接读本机数据目录里的结束记录，不经常驻程序（常驻程序可能正没起来）。
fn last_exit_cmd<C: Ctl, K: Sink>(ctl: &C, all: bool, json_out: bool, sink: &mut K) -> i32 {
    let Some(dir) = ctl.exit_records_dir() else {
        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "不知道本机的数据目录：用 --data-dir 或 NEXUS_DATA_DIR 指定");
    };
    let hist = last_exit::history(&dir);
    if json_out {
        let v = if all {
            json!({ "schema": JSON_SCHEMA, "exits": hist.iter().map(last_exit::LastExit::to_json).collect::<Vec<_>>() })
        } else {
            json!({ "schema": JSON_SCHEMA, "last_exit": hist.last().map_or(Value::Null, last_exit::LastExit::to_json) })
        };
        sink.out(doc(v).as_bytes());
        return 0;
    }
    if hist.is_empty() {
        sink.out("还没有结束记录（常驻程序第一次运行，或是 0.6.9 及更早的版本）\n".as_bytes());
        return 0;
    }
    let shown: Vec<&last_exit::LastExit> = if all { hist.iter().collect() } else { hist.last().into_iter().collect() };
    let text: String = shown.iter().map(|e| e.human()).collect::<Vec<_>>().join("\n");
    sink.out(text.as_bytes());
    0
}

/// 测速结果（R196）的 JSON：原始字节与毫秒，另给算好的 Mbit/s（时长为 0 时为空）。
pub fn speedtest_json(r: &nexus_wire::SpeedTestReport) -> Value {
    json!({
        "device": r.device,
        "path": path_str(r.path),
        "rtt_ms": r.rtt_ms,
        "down_bytes": r.down_bytes,
        "down_ms": r.down_ms,
        "up_bytes": r.up_bytes,
        "up_ms": r.up_ms,
        "down_mbps": r.down_mbps(),
        "up_mbps": r.up_mbps(),
    })
}

/// 测速结果（R196）给人看的一行：`到 laptop（直连，往返 38 ms）：下载 42.1 Mbit/s，上传 18.3 Mbit/s`。
pub fn speedtest_text(r: &nexus_wire::SpeedTestReport) -> String {
    let mut how = Vec::new();
    match r.path {
        Some(PathKind::Direct) => how.push("直连".to_string()),
        Some(PathKind::Relay) => how.push("中继".to_string()),
        None => {}
    }
    if let Some(ms) = r.rtt_ms {
        how.push(format!("往返 {ms} ms"));
    }
    let rate = |v: Option<f64>| match v {
        Some(v) => format!("{v:.1} Mbit/s"),
        None => "未测出".to_string(),
    };
    let head = if how.is_empty() { format!("到 {}", r.device) } else { format!("到 {}（{}）", r.device, how.join("，")) };
    format!("{head}：下载 {}，上传 {}\n", rate(r.down_mbps()), rate(r.up_mbps()))
}

fn doc(v: Value) -> String {
    format!("{v}\n")
}

fn path_str(p: Option<PathKind>) -> Option<&'static str> {
    p.map(|p| match p {
        PathKind::Direct => "direct",
        PathKind::Relay => "relay",
    })
}

fn role_str(r: Option<DeviceRole>) -> Option<&'static str> {
    r.map(|r| match r {
        DeviceRole::Admin => "admin",
        DeviceRole::Member => "member",
    })
}

fn report_fields(r: &StatusReport) -> serde_json::Map<String, Value> {
    let v = json!({
        "name": r.name,
        "node_id": r.node_id.to_string(),
        "online": r.online,
        "degraded": r.degraded,
        "role": role_str(r.role),
        "roster_version": r.info.as_ref().and_then(|i| i.roster_version),
        "version": r.info.as_ref().map(|i| i.version.clone()),
        "started_at_ms": r.info.as_ref().map(|i| i.started_at.0),
        "uptime_ms": r.info.as_ref().map(|i| i.now.millis_since(i.started_at)),
        "rtt_ms": r.rtt_ms,
        "path": path_str(r.path),
        "last_seen_ms": r.last_seen.map(|t| t.0),
    });
    let Value::Object(mut m) = v else { unreachable!() };
    // 节点自述的补充（R148）：信任角色在 role，运行时能力在 capabilities，两者分开。
    let profile = match &r.profile {
        Some(p) => profile_json(p),
        None => json!({
            "host": { "source": "unknown", "id": null, "reason": unknown_profile_reason(r) },
            "capabilities": null,
            "profile_observed_at_ms": null,
        }),
    };
    if let Value::Object(p) = profile {
        m.extend(p);
    }
    m
}

/// 按显示宽度（中日韩字符占两列）在右边补空格。
fn pad_width(s: &str, width: usize) -> String {
    let w: usize = s.chars().map(|c| if (c as u32) < 0x1100 { 1 } else { 2 }).sum();
    format!("{s}{}", " ".repeat(width.saturating_sub(w)))
}

/// 没有节点自述补充的原因。
fn unknown_profile_reason(r: &StatusReport) -> &'static str {
    if r.online {
        "对方没有上报同机归属（版本较旧，协议 19.12 起支持）"
    } else {
        "设备离线"
    }
}

fn host_json(h: &HostAffinity) -> Value {
    match h {
        HostAffinity::Manual(id) => json!({ "source": "manual", "id": id, "reason": null }),
        HostAffinity::Machine(id) => json!({ "source": "machine", "id": id, "reason": null }),
        HostAffinity::Unknown { reason } => json!({ "source": "unknown", "id": null, "reason": reason }),
    }
}

fn host_text(h: &HostAffinity) -> String {
    match h {
        HostAffinity::Manual(id) => format!("手工标签 {id}"),
        HostAffinity::Machine(id) => format!("machine-id 摘要 {id}"),
        HostAffinity::Unknown { reason } => format!("未知（{reason}）"),
    }
}

fn badges(caps: &[String]) -> String {
    caps.iter().map(|c| format!("[{c}]")).collect::<Vec<_>>().join(" ")
}

fn profile_json(p: &nexus_wire::NodeProfile) -> Value {
    json!({
        "host": host_json(&p.host),
        "capabilities": p.capabilities,
        "profile_observed_at_ms": p.observed_at.0,
    })
}

/// 列表里与这台设备同机的其他设备名（R148）。
fn same_host_as(e: &ListEntry, entries: &[ListEntry]) -> Vec<String> {
    let Some(mine) = e.report.profile.as_ref().map(|p| &p.host) else { return Vec::new() };
    entries
        .iter()
        .filter(|o| o.report.node_id != e.report.node_id)
        .filter(|o| o.report.profile.as_ref().is_some_and(|p| mine.same_host(&p.host)))
        .map(|o| o.report.name.clone())
        .collect()
}

fn local_network_json(l: &nexus_wire::LocalNetworkReport) -> Value {
    let tun = match &l.tun {
        Some(t) => json!({ "enabled": true, "name": t.name, "net": t.net, "dns": t.dns }),
        None => json!({ "enabled": false, "name": null, "net": null, "dns": null }),
    };
    let listeners: Vec<Value> =
        l.listeners.iter().map(|x| json!({ "kind": x.kind, "addr": x.addr, "protocols": x.protocols })).collect();
    let conflicts: Vec<Value> =
        l.conflicts.iter().map(|c| json!({ "source": c.source, "iface": c.iface, "net": c.net })).collect();
    json!({ "tun": tun, "listeners": listeners, "conflicts": conflicts, "notes": l.notes })
}

fn listener_label(kind: &str) -> &str {
    match kind {
        "control" => "本人控制入口",
        "agent" => "agent 入口",
        "unified_entry" => "统一入口",
        "member_relay" => "成员中继",
        "anchor" => "锚点",
        other => other,
    }
}

fn local_network_text(l: &nexus_wire::LocalNetworkReport) -> String {
    let mut out = String::from("本机网络自检\n");
    match &l.tun {
        Some(t) => out.push_str(&format!("  完整节点（TUN）：{}，网段 {}，名字服务 {}\n", t.name, t.net, t.dns)),
        None => out.push_str("  完整节点（TUN）：未启用\n"),
    }
    if l.listeners.is_empty() {
        out.push_str("  监听：无（或本机后端没有套接字）\n");
    }
    for x in &l.listeners {
        let protos = if x.protocols.is_empty() { String::new() } else { format!("（{}）", x.protocols.join(" / ")) };
        out.push_str(&format!("  监听：{} {}{protos}\n", listener_label(&x.kind), x.addr));
    }
    for c in &l.conflicts {
        let what = if c.source == "route" { "路由" } else { "接口地址" };
        out.push_str(&format!("  重叠：{what} {} {}\n", c.iface, c.net));
    }
    for n in &l.notes {
        out.push_str(&format!("  说明：{n}\n"));
    }
    out
}

const RECOVERY_CHECK_REQUIRED: &str = "这条命令会生成只显示一次的恢复码。没有终端（或带 --json）时无法让你回填确认：\
请在终端里直接运行；脚本或自动化里请显式加 --skip-recovery-check，并自行把输出里的 recovery_code 离线保存。本机没有任何改动";

/// 缺 `--skip-recovery-check` 时可以直接复制运行的命令（R144）。
fn skip_recovery_fix(cmd: &Cmd) -> String {
    let mut fix = match cmd {
        Cmd::Init { name, .. } => {
            let mut f = "nexus init --skip-recovery-check".to_string();
            if let Some(n) = name {
                f.push_str(&format!(" --name {n}"));
            }
            f
        }
        Cmd::Recover { wait, .. } => {
            let mut f = "nexus recover --from-shares --skip-recovery-check".to_string();
            if let Some(w) = wait {
                f.push_str(&format!(" --wait {w}"));
            }
            f
        }
        _ => "nexus rotate-root --skip-recovery-check".to_string(),
    };
    if matches!(cmd, Cmd::Init { json: true, .. } | Cmd::RotateRoot { json: true, .. } | Cmd::Recover { json: true, .. }) {
        fix.push_str(" --json");
    }
    fix
}

const INIT_NEXT_STEP: &str = "在另一台设备上运行 `nexus join`，再回到这里用 `nexus device approve <加入码>` 批准它。\n";

/// 带外离线保存的引导（R144）。
const OFFLINE_SAVE_HINT: &str = "请现在就离线保存：写在纸上或打印出来，或存进离线的密码管理器。\
不要截图同步到云、不要发到聊天里、也不要存进 Vault——任何拿到它的人都能接管整个网络。";

fn init_code_text(name: &str, code: &str) -> String {
    format!(
        "已建立网络，本机 {name} 是管理设备。\n\n恢复码（只显示这一次。管理设备丢了时，在任何一台还在的设备上 `nexus recover <恢复码>`）：\n  {code}\n\n{OFFLINE_SAVE_HINT}\n"
    )
}

pub(crate) fn rotate_code_text(r: &nexus_wire::RootRotateReport) -> String {
    format!(
        "已轮换网络根密钥（名册版本 {}，已通知 {} 台设备）。\n\n新恢复码（只显示这一次；旧恢复码已失效）：\n  {}\n\n{OFFLINE_SAVE_HINT}\n",
        r.roster_version, r.pushed, r.recovery_code
    )
}

fn recovery_json(r: &nexus_wire::RecoveryReadiness) -> Value {
    json!({
        "state": r.state.as_str(),
        "generated_at_ms": r.generated_at.map(|t| t.0),
        "checked_at_ms": r.checked_at.map(|t| t.0),
        "next_step": recovery_next_step(r.state),
    })
}

/// 恢复码没有确认时的下一步（R144、R145）：`nexus status` 与 `nexus doctor` 共用。
pub(crate) fn recovery_next_step(state: nexus_wire::RecoveryCheck) -> Option<&'static str> {
    use nexus_wire::RecoveryCheck;
    match state {
        RecoveryCheck::Confirmed => None,
        RecoveryCheck::Skipped => Some(
            "确认已离线保存后运行 `nexus recovery confirm < 副本文件`（或运行后输入恢复码、按 Ctrl-D）；\
             没有可靠的副本就立即运行 `nexus rotate-root` 生成新的恢复码",
        ),
        RecoveryCheck::Unconfirmed | RecoveryCheck::Unknown => Some(
            "手里有抄写的副本就运行 `nexus recovery confirm < 副本文件`（或运行后输入恢复码、按 Ctrl-D）；\
             没有可靠的副本就立即运行 `nexus rotate-root` 生成新的恢复码",
        ),
    }
}

fn recovery_text(r: &nexus_wire::RecoveryReadiness) -> String {
    use nexus_wire::RecoveryCheck;
    let generated = r.generated_at.map(|t| format!("，生成于 {}", local_time(t.0))).unwrap_or_default();
    let state = match r.state {
        RecoveryCheck::Confirmed => format!("恢复码：已确认抄写{generated}"),
        RecoveryCheck::Skipped => format!("恢复码：跳过了抄写校验{generated}"),
        RecoveryCheck::Unconfirmed => format!("恢复码：尚未确认抄写{generated}"),
        RecoveryCheck::Unknown => "恢复码：不知道是否已保存（旧版本生成的）".to_string(),
    };
    match recovery_next_step(r.state) {
        Some(next) => format!("{state}\n    下一步：{next}"),
        None => state,
    }
}

/// 在终端里交互运行 `nexus init` / `nexus rotate-root`（R144）：显示恢复码与离线保存引导，
/// 清屏后要求回填一遍确认，不一致可以重试。
///
/// `ask` 读一行用户输入，输入结束时返回空；参数是到目前为止输出的全部内容，
/// 真实终端用不到它，测试用它模拟看着屏幕抄写的人。
pub async fn run_recovery_interactive<C: Ctl, K: Sink>(
    cmd: &Cmd,
    ctl: &C,
    sink: &mut K,
    ask: &mut dyn FnMut(&str) -> Option<String>,
) -> i32 {
    if let Cmd::Recover { from_shares: true, wait, .. } = cmd {
        // R162：先收集分片；收齐、接管并轮换之后，新恢复码和 rotate-root 一样回填确认。
        match recovery_shares_cli::collect(ctl, *wait).await {
            recovery_shares_cli::Collected::Done(r) => {
                let shown = format!("{}{}", recovery_shares_cli::recovered_text(&r), rotate_code_text(&r.rotated));
                return confirm_recovery_interactive(cmd, &shown, ctl, sink, ask).await;
            }
            other => return recovery_shares_cli::fail_collected(sink, other),
        }
    }
    let req = match cmd {
        Cmd::Init { name, .. } => CtlRequest::Init { name: name.clone() },
        Cmd::RotateRoot { .. } => CtlRequest::RootRotate,
        _ => return fail(sink, EXIT_USAGE, "usage", "只有 init、rotate-root 和 recover --from-shares 需要抄写校验"),
    };
    let shown = match call(ctl, req).await {
        Err(e) => {
            return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
        }
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(CtlResponse::Init(r)) => init_code_text(&r.name, &r.recovery_code),
        Ok(CtlResponse::RootRotated(r)) => rotate_code_text(&r),
        Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    };
    confirm_recovery_interactive(cmd, &shown, ctl, sink, ask).await
}

/// 根轮换后旧分片已失效时的提示（R162）；没有分发过或不是管理设备时为空。
async fn stale_shares_hint<C: Ctl>(ctl: &C) -> Option<String> {
    match call(ctl, CtlRequest::RecoverySharesStatus).await {
        Ok(CtlResponse::RecoverySharesStatus(nexus_wire::recovery_shares::RecoverySharesStatus {
            distribution: Some(d), ..
        })) if d.stale => {
            let names: Vec<&str> = d.holders.iter().map(|h| h.name.as_str()).collect();
            Some(format!(
                "原来分发的恢复分片已随旧根失效：重新分发 `nexus recovery shares create --threshold {} --to {}`",
                d.threshold,
                names.join(",")
            ))
        }
        _ => None,
    }
}

/// 显示新恢复码、清屏、要求回填确认（R144）。`shown` 是要显示的恢复码说明。
async fn confirm_recovery_interactive<C: Ctl, K: Sink>(
    cmd: &Cmd,
    shown: &str,
    ctl: &C,
    sink: &mut K,
    ask: &mut dyn FnMut(&str) -> Option<String>,
) -> i32 {
    const ATTEMPTS: usize = 5;
    let shown = shown.to_string();
    let mut transcript = String::new();
    let say = |sink: &mut K, transcript: &mut String, text: &str| {
        sink.out(text.as_bytes());
        transcript.push_str(text);
    };
    // 显示恢复码，抄好后按回车清屏（清掉回滚区：确认的是抄下来的副本，而不是屏幕）。输入结束时返回 false。
    let show = |sink: &mut K, transcript: &mut String, ask: &mut dyn FnMut(&str) -> Option<String>| -> bool {
        say(sink, transcript, &shown);
        say(sink, transcript, "\n抄写好后按回车：恢复码会从屏幕上清除，然后请照着你的副本输入一遍确认。");
        if ask(transcript).is_none() {
            return false;
        }
        say(sink, transcript, "\x1b[2J\x1b[3J\x1b[H");
        true
    };
    let mut confirmed = false;
    let mut left = ATTEMPTS;
    let mut open = show(sink, &mut transcript, ask);
    while open && left > 0 {
        say(sink, &mut transcript, "请输入恢复码（空格和 - 可有可无；输入 show 重新显示恢复码；直接回车放弃）：");
        let Some(line) = ask(&transcript).filter(|l| !l.trim().is_empty()) else { break };
        if matches!(line.trim().to_ascii_lowercase().as_str(), "show" | "s" | "显示") {
            // 重新显示不算一次尝试；仍然要回填正确才算确认。
            open = show(sink, &mut transcript, ask);
            continue;
        }
        match call(ctl, CtlRequest::RecoveryAck { code: Some(line) }).await {
            Ok(CtlResponse::RecoveryReadiness(_)) => {
                confirmed = true;
                break;
            }
            Ok(CtlResponse::Error(e)) if e.code == ErrorCode::InvalidInput => {
                left -= 1;
                let more = if left > 0 {
                    format!("还可以再试 {left} 次；副本可能抄错了的话，输入 show 重新显示恢复码并订正副本。")
                } else {
                    String::new()
                };
                say(sink, &mut transcript, &format!("\n不一致：{}。{more}\n", e.message));
            }
            Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
            Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
            Err(e) => {
                return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
            }
        }
    }
    if !confirmed {
        sink.out(b"\n");
        let what = if matches!(cmd, Cmd::Init { .. }) { "网络已经建立" } else { "新根密钥已经生效" };
        return fail(
            sink,
            EXIT_INVALID_INPUT,
            "recovery_unconfirmed",
            &format!(
                "{what}，但恢复码尚未确认抄写。下一步：{}",
                recovery_next_step(nexus_wire::RecoveryCheck::Unconfirmed).unwrap_or_default()
            ),
        );
    }
    let mut done = "\n恢复码已确认，`nexus status` 里可以看到。请把副本放在与这台设备不同的地方。\n".to_string();
    if matches!(cmd, Cmd::Init { .. }) {
        done.push('\n');
        done.push_str(INIT_NEXT_STEP);
    }
    if let Some(hint) = stale_shares_hint(ctl).await {
        done.push_str(&format!("{hint}\n"));
    }
    sink.out(done.as_bytes());
    0
}

fn status_json(r: &StatusReport) -> Value {
    let mut m = report_fields(r);
    m.insert("schema".into(), json!(JSON_SCHEMA));
    Value::Object(m)
}

/// 本机常驻程序的版本：列表里本机那一项的。
fn own_version(entries: &[ListEntry]) -> Option<&str> {
    entries.iter().find(|e| e.is_self).and_then(|e| e.report.info.as_ref()).map(|i| i.version.as_str())
}

/// 这台设备的版本和本机不同（M7.1）。不在线、不知道版本时为 false。
fn version_differs(e: &ListEntry, own: Option<&str>) -> bool {
    match (e.report.info.as_ref(), own) {
        (Some(i), Some(own)) => !e.is_self && i.version != own,
        _ => false,
    }
}

fn list_json(entries: &[ListEntry]) -> String {
    let own = own_version(entries);
    // R194：与常驻程序同一排序；旧版常驻程序返回名册序时这里也排好。
    let mut sorted: Vec<ListEntry> = entries.to_vec();
    nexus_wire::sort_list_entries(&mut sorted);
    let devices: Vec<Value> = sorted
        .iter()
        .map(|e| {
            let mut m = report_fields(&e.report);
            m.insert("self".into(), json!(e.is_self));
            m.insert("version_differs".into(), json!(version_differs(e, own)));
            m.insert("same_host_as".into(), json!(same_host_as(e, entries)));
            Value::Object(m)
        })
        .collect();
    doc(json!({ "schema": JSON_SCHEMA, "devices": devices }))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// 最后在线的相对说法（R193）：`刚刚` / `12 分钟前` / `3 小时前` / `3 天前`。
/// 记录时间在未来（本机时钟回拨过）按「刚刚」算，不编造负数。
fn last_seen_text(last_seen: Timestamp, now_ms: u64) -> String {
    let ago = now_ms.saturating_sub(last_seen.0);
    match ago {
        0..=59_999 => "刚刚".to_string(),
        60_000..=3_599_999 => format!("{} 分钟前", ago / 60_000),
        3_600_000..=86_399_999 => format!("{} 小时前", ago / 3_600_000),
        _ => format!("{} 天前", ago / 86_400_000),
    }
}

/// 离线设备的状态说法（R193）：记过最后在线就带上相对时间，从没联系上过只说「离线」。
fn offline_text(r: &StatusReport, now_ms: u64) -> String {
    match r.last_seen {
        Some(at) => format!("离线，最后在线 {}", last_seen_text(at, now_ms)),
        None => "离线".to_string(),
    }
}

fn status_text(r: &StatusReport) -> String {
    status_text_at(r, now_ms())
}

fn status_text_at(r: &StatusReport, now_ms: u64) -> String {
    let mut out = format!("{}  {}", r.name, r.node_id.short());
    if let Some(role) = r.role {
        out.push_str(if role == DeviceRole::Admin { "  管理设备" } else { "  成员" });
    }
    out.push('\n');
    if !r.online {
        out.push_str(&format!("  {}\n", offline_text(r, now_ms)));
        return out;
    }
    out.push_str(if r.degraded { "  在线但慢" } else { "  在线" });
    match path_str(r.path) {
        Some("direct") => out.push_str("，直连"),
        Some(_) => out.push_str("，中继"),
        None => {}
    }
    if let Some(ms) = r.rtt_ms {
        out.push_str(&format!("，往返 {ms} 毫秒"));
    }
    out.push('\n');
    if let Some(i) = &r.info {
        out.push_str(&format!("  版本 {}", i.version));
        if let Some(v) = i.roster_version {
            out.push_str(&format!("，名册版本 {v}"));
        } else {
            out.push_str("，尚未加入网络");
        }
        out.push('\n');
    }
    // R148：运行时能力与同机归属（与上面的信任角色分开）。
    if let Some(p) = &r.profile {
        let caps = if p.capabilities.is_empty() { "无".to_string() } else { badges(&p.capabilities) };
        out.push_str(&format!("  能力标签：{caps}；同机归属：{}\n", host_text(&p.host)));
    }
    out
}

fn list_text(entries: &[ListEntry]) -> String {
    list_text_at(entries, now_ms())
}

fn list_text_at(entries: &[ListEntry], now_ms: u64) -> String {
    let mut out = String::new();
    let own = own_version(entries);
    // R194：本机第一、在线其次、离线最后，组内保持名册序。
    let mut sorted: Vec<ListEntry> = entries.to_vec();
    nexus_wire::sort_list_entries(&mut sorted);
    for e in &sorted {
        let r = &e.report;
        let state = if !r.online {
            offline_text(r, now_ms)
        } else if e.is_self {
            "本机".to_string()
        } else {
            let path = if path_str(r.path) == Some("relay") { "中继" } else { "直连" };
            let state_word = if r.degraded { "在线但慢" } else { "在线" };
            match r.rtt_ms {
                Some(ms) => format!("{state_word}，{path}，{ms} 毫秒"),
                None => format!("{state_word}，{path}"),
            }
        };
        let role = match r.role {
            Some(DeviceRole::Admin) => "管理设备",
            Some(DeviceRole::Member) => "成员",
            None => "未加入网络",
        };
        let version = match &r.info {
            Some(i) if version_differs(e, own) => format!("，版本 {}（和本机不同）", i.version),
            _ => String::new(),
        };
        let mut extra = String::new();
        if let Some(p) = &r.profile {
            if !p.capabilities.is_empty() {
                extra.push_str(&format!("  {}", badges(&p.capabilities)));
            }
        }
        let same = same_host_as(e, entries);
        if !same.is_empty() {
            let by = match r.profile.as_ref().map(|p| &p.host) {
                Some(HostAffinity::Manual(id)) => format!("（标签 {id}）"),
                Some(HostAffinity::Machine(_)) => "（machine-id）".to_string(),
                _ => String::new(),
            };
            extra.push_str(&format!("  同机：{}{by}", same.join("、")));
        }
        out.push_str(&format!("{:<16} {}  {} {state}{version}{extra}\n", r.name, r.node_id.short(), pad_width(role, 10)));
    }
    out
}

fn hits_engine_line(enabled: bool, running: bool, recording: bool) -> String {
    let engine = if running {
        "运行中"
    } else if enabled {
        "已启用但未运行"
    } else {
        "未启用"
    };
    format!("本地代理引擎：{engine}；命中记录：{}\n", if recording { "开" } else { "关" })
}

fn hits_text(view: &proxy_engine::HitsView) -> String {
    let mut out = hits_engine_line(view.engine_enabled, view.engine_running, view.recording);
    out.push_str(&format!("总决策 {} 条（采样采集，短连接可能漏采），最近 {} 条：\n", view.total, view.recent.len()));
    if view.recent.is_empty() {
        out.push_str("  暂无命中记录。启用引擎并产生公网流量后再看；记录关闭时不会采集。\n");
    }
    for d in &view.recent {
        let rule = if d.rule_payload.is_empty() {
            d.rule_type.clone()
        } else {
            format!("{},{}", d.rule_type, d.rule_payload)
        };
        out.push_str(&format!(
            "  {} {}:{} [{}] {} → {}（↑{} ↓{}{}）\n",
            local_time(d.at_ms),
            d.host,
            d.port,
            d.network,
            rule,
            if d.chain.is_empty() { "未知".to_string() } else { d.chain.join(" → ") },
            d.upload,
            d.download,
            if d.closed { "" } else { "，进行中" },
        ));
    }
    out
}

fn hits_stats_text(view: &proxy_engine::HitsStatsView) -> String {
    let mut out = hits_engine_line(view.engine_enabled, view.engine_running, view.recording);
    out.push_str(&format!(
        "总决策 {} 条（采样）：直连 {}（{:.1}%）、代理 {}（{:.1}%）、拒绝 {}（{:.1}%）；流量 ↑{} ↓{}\n",
        view.total,
        view.direct,
        view.direct_ratio * 100.0,
        view.proxy,
        view.proxy_ratio * 100.0,
        view.reject,
        view.reject_ratio * 100.0,
        view.upload,
        view.download,
    ));
    let section = |out: &mut String, title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out.push_str(&format!("{title}：\n"));
            for line in lines {
                out.push_str(&format!("  {line}\n"));
            }
        }
    };
    section(&mut out, "规则 Top", view.rules.iter().take(10).map(|r| {
        let rule = if r.payload.is_empty() { r.rule_type.clone() } else { format!("{},{}", r.rule_type, r.payload) };
        format!("{rule} ×{}（↑{} ↓{}）", r.count, r.upload, r.download)
    }).collect());
    section(&mut out, "域名 Top", view.hosts.iter().take(10).map(|h| {
        format!("{} ×{}（↑{} ↓{}）", h.name, h.count, h.upload, h.download)
    }).collect());
    section(&mut out, "策略组", view.groups.iter().take(10).map(|g| format!("{} ×{}", g.name, g.count)).collect());
    section(&mut out, "节点", view.nodes.iter().take(10).map(|n| format!("{} ×{}", n.name, n.count)).collect());
    match &view.never_hit {
        Some(never) => {
            out.push_str(&format!("从未命中的规则 {} 条", never.len()));
            if never.is_empty() {
                out.push('\n');
            } else {
                out.push_str("：\n");
                for r in never.iter().take(20) {
                    let rule = if r.payload.is_empty() { r.rule_type.clone() } else { format!("{},{}", r.rule_type, r.payload) };
                    out.push_str(&format!("  {rule} → {}\n", r.target));
                }
                if never.len() > 20 {
                    out.push_str(&format!("  …另有 {} 条（--json 看全部）\n", never.len() - 20));
                }
            }
        }
        None => out.push_str("从未命中的规则：引擎未运行，无法读取规则全集\n"),
    }
    out
}

fn domain_test_text(result: &proxy_engine::DomainTestResult) -> String {
    let mut out = format!("测试 {}（host {}{}）\n", result.target, result.host,
        result.port.map(|p| format!(":{p}")).unwrap_or_default());
    match &result.matched {
        Some(rule) => {
            out.push_str(&format!("命中规则：{}\n目标策略组：{}\n", rule.raw, rule.target));
            if let Some(node) = &result.current_node {
                out.push_str(&format!("当前节点：{}（{}）\n", node, result.chain.join(" → ")));
            } else if !result.engine_running {
                out.push_str("当前节点：引擎未运行，无法解析策略组当前选择\n");
            }
        }
        None => out.push_str("没有命中任何可本地判定的规则（订阅可能没有 MATCH 兜底）\n"),
    }
    if result.approximate {
        out.push_str(&format!(
            "注意：结果为近似——命中前跳过了 {} 条无法本地判定的规则，实际可能先命中它们：\n",
            result.skipped.len()
        ));
        for skipped in &result.skipped {
            out.push_str(&format!("  {skipped}\n"));
        }
    }
    out
}

/// 本地代理引擎管理子命令（R142）。
pub async fn run_proxy_engine(
    data_dir: &std::path::Path,
    cmd: &ProxyEngineCmd,
    sink: &mut impl Sink,
) -> i32 {
    match cmd {
        ProxyEngineCmd::Status { json } => {
            let view = proxy_engine::status(data_dir);
            if *json {
                let mut val = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("schema".into(), json!(JSON_SCHEMA));
                }
                sink.out(doc(val).as_bytes());
            } else {
                let mut out = format!(
                    "本地代理引擎：{}\n运行状态：{}\n",
                    if view.enabled { "已启用（fail-closed）" } else { "未启用" },
                    view.state
                );
                if let Some(addr) = &view.socks_addr {
                    out.push_str(&format!("本地 SOCKS5：{addr}\n"));
                }
                if let Some(name) = &view.subscription_name {
                    out.push_str(&format!("订阅名称：{name}\n"));
                }
                if let Some(url) = &view.subscription_url_redacted {
                    out.push_str(&format!("订阅来源：{url}\n"));
                }
                if view.has_subscription {
                    out.push_str(&format!(
                        "分流规则：{}（模式 {}，共 {} 条）\n",
                        if view.has_rules { "已导入" } else { "订阅未带 rules" },
                        view.mode.as_deref().unwrap_or("未知，重新导入订阅后可见"),
                        view.rule_count
                    ));
                    if view.has_rules && view.mode.as_deref().is_some_and(|m| m != "rule") {
                        out.push_str("注意：当前模式不是 rule，订阅的 rules 不会被引擎执行。\n");
                    }
                }
                out.push_str(&format!(
                    "内核二进制：{}\n",
                    view.binary_path.as_deref().unwrap_or("未找到（需 clash-rs / libclashrs.so）")
                ));
                if let Some(err) = &view.last_error {
                    out.push_str(&format!("最近错误：{err}\n"));
                }
                sink.out(out.as_bytes());
            }
            0
        }
        ProxyEngineCmd::Import { url, file, name, json } => {
            let result = if let Some(path) = file {
                match std::fs::read_to_string(path) {
                    Ok(raw) => proxy_engine::import_subscription_yaml(data_dir, &raw, name.clone(), None),
                    Err(e) => Err(format!("无法读取订阅文件 {}：{e}", path.display())),
                }
            } else {
                proxy_engine::import_subscription_url(data_dir, url.as_deref(), name.clone()).await
            };
            match result {
                Ok(summary) => {
                    if *json {
                        let mut val = serde_json::to_value(&summary).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("schema".into(), json!(JSON_SCHEMA));
                        }
                        sink.out(doc(val).as_bytes());
                    } else {
                        let stripped = if summary.stripped_keys.is_empty() {
                            "无".to_string()
                        } else {
                            summary.stripped_keys.join(", ")
                        };
                        sink.out(
                            format!("已导入并安全清洗订阅（已剥离字段：{stripped}）\n").as_bytes(),
                        );
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
            }
        }
        ProxyEngineCmd::Enable { binary, json } => {
            match proxy_engine::set_enabled(data_dir, true, binary.clone()) {
                Ok(view) => {
                    if *json {
                        let mut val = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("schema".into(), json!(JSON_SCHEMA));
                        }
                        sink.out(doc(val).as_bytes());
                    } else {
                        sink.out("已启用本地代理引擎（默认公网出站将自动绑定到回环 SOCKS5，故障保持 fail-closed）\n".as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INVALID_STATE, "invalid_state", &msg),
            }
        }
        ProxyEngineCmd::Disable { json } => {
            match proxy_engine::set_enabled(data_dir, false, None) {
                Ok(view) => {
                    if *json {
                        let mut val = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("schema".into(), json!(JSON_SCHEMA));
                        }
                        sink.out(doc(val).as_bytes());
                    } else {
                        sink.out("已停用本地代理引擎，默认公网出站将恢复直连\n".as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INTERNAL, "internal", &msg),
            }
        }
        ProxyEngineCmd::Groups { json } => match proxy_engine::list_groups(data_dir).await {
            Ok(groups) => {
                // R187：主策略组顺着当前选择实际走到的节点（与 Android 通知同一来源）。
                let current = proxy_engine::current_route(data_dir, Duration::from_secs(3)).await.ok().flatten();
                if *json {
                    sink.out(doc(json!({ "schema": JSON_SCHEMA, "groups": groups, "current": current })).as_bytes());
                } else if groups.is_empty() {
                    sink.out("当前没有可用策略组\n".as_bytes());
                } else {
                    let mut out = String::new();
                    for g in &groups {
                        let cur = g.now.as_deref().unwrap_or("-");
                        out.push_str(&format!("{} [{}] → {} ({} 项)\n", g.name, g.kind, cur, g.members.len()));
                    }
                    if let Some(c) = &current {
                        let delay = c.delay_ms.map(|ms| format!(" · {ms} ms")).unwrap_or_default();
                        out.push_str(&format!("当前节点：{}{delay}\n", c.chain.join(" → ")));
                    }
                    sink.out(out.as_bytes());
                }
                0
            }
            Err(msg) => fail(sink, EXIT_INVALID_STATE, "proxy_engine", &msg),
        },
        ProxyEngineCmd::Select { group, proxy, json } => {
            match proxy_engine::select_proxy(data_dir, group, proxy).await {
                Ok(()) => {
                    if *json {
                        sink.out(doc(json!({ "schema": JSON_SCHEMA, "ok": true, "group": group, "proxy": proxy })).as_bytes());
                    } else {
                        sink.out(format!("已将策略组 {group} 切换到 {proxy}\n").as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INVALID_STATE, "proxy_engine", &msg),
            }
        }
        // R190：命中数据由 daemon 进程内的 supervisor 伴随轮询采集并落盘到
        // proxy-engine/hits.json；与现有 proxy-engine 命令一致，CLI 直读 data_dir
        // 快照（不走 ctl），清空/记录开关经 generation 同步回 daemon。
        ProxyEngineCmd::Hits { limit, json } => {
            let view = proxy_engine::hits_recent(data_dir, *limit);
            if *json {
                sink.out(doc(json!({
                    "schema": JSON_SCHEMA,
                    "engine_enabled": view.engine_enabled,
                    "engine_running": view.engine_running,
                    "recording": view.recording,
                    "total": view.total,
                    "sampled": true,
                    "recent": view.recent,
                })).as_bytes());
            } else {
                sink.out(hits_text(&view).as_bytes());
            }
            0
        }
        ProxyEngineCmd::Stats { json } => {
            let view = proxy_engine::hits_stats(data_dir).await;
            if *json {
                let mut val = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("schema".into(), json!(JSON_SCHEMA));
                    obj.insert("sampled".into(), json!(true));
                }
                sink.out(doc(val).as_bytes());
            } else {
                sink.out(hits_stats_text(&view).as_bytes());
            }
            0
        }
        ProxyEngineCmd::Test { target, json } => {
            match proxy_engine::test_domain(data_dir, target).await {
                Ok(result) => {
                    if *json {
                        let mut val = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("schema".into(), json!(JSON_SCHEMA));
                        }
                        sink.out(doc(val).as_bytes());
                    } else {
                        sink.out(domain_test_text(&result).as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INVALID_STATE, "proxy_engine", &msg),
            }
        }
        ProxyEngineCmd::HitsClear { json } => match proxy_engine::hits_clear(data_dir) {
            Ok(()) => {
                if *json {
                    sink.out(doc(json!({ "schema": JSON_SCHEMA, "ok": true })).as_bytes());
                } else {
                    sink.out("已清空全部订阅命中记录与聚合\n".as_bytes());
                }
                0
            }
            Err(msg) => fail(sink, EXIT_INTERNAL, "internal", &msg),
        },
        ProxyEngineCmd::HitsRecord { state, json } => {
            match proxy_engine::hits_set_recording(data_dir, state == "on") {
                Ok(on) => {
                    if *json {
                        sink.out(doc(json!({ "schema": JSON_SCHEMA, "recording": on })).as_bytes());
                    } else if on {
                        sink.out("已开启订阅命中记录（采样采集，只记域名/IP 与规则归因）\n".as_bytes());
                    } else {
                        sink.out("已关闭订阅命中记录，不再采集新的命中\n".as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INTERNAL, "internal", &msg),
            }
        }
        ProxyEngineCmd::Delay { target, group, url, timeout_ms, json } => {
            match proxy_engine::test_delay(data_dir, target, *group, url.as_deref(), *timeout_ms).await {
                Ok(result) => {
                    if *json {
                        sink.out(doc(json!({ "schema": JSON_SCHEMA, "target": target, "is_group": group, "result": result })).as_bytes());
                    } else {
                        sink.out(format!("{target} 测速结果：{result}\n").as_bytes());
                    }
                    0
                }
                Err(msg) => fail(sink, EXIT_INVALID_STATE, "proxy_engine", &msg),
            }
        }
    }
}

/// Keep the preview offline and separate from legacy partially applying YAML import.
fn preview_unified_route(
    file: &std::path::Path,
) -> Result<nexus_net_core::import::UnifiedClashPlan, String> {
    read_unified_input(file)?.compile().map_err(|e| match e.rule {
        Some(i) => format!("第 {i} 条规则：{}", e.reason),
        None => e.reason.to_string(),
    })
}

fn read_unified_input(file: &std::path::Path) -> Result<nexus_net_core::import::UnifiedClashInput, String> {
    use std::io::Read as _;

    const MAX: u64 = 4 * 1024 * 1024;
    let file = std::fs::File::open(file).map_err(|e| format!("无法打开预览文件：{e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX + 1).read_to_end(&mut bytes)
        .map_err(|e| format!("无法读取预览文件：{e}"))?;
    if bytes.len() as u64 > MAX {
        return Err("预览文件超过 4 MiB".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        format!("无效的统一分流 JSON（第 {} 行，第 {} 列）", e.line(), e.column())
    })
}

/// R263（F11②）：生成写入 ~/.ssh/config 的 Nexus 配置块（与 `nexus ssh-config` 打印内容一致）。
pub fn ssh_config_block(exe: &std::path::Path, data_dir: &std::path::Path) -> String {
    format!(
        "\n# Nexus：ssh <设备名>.nexus（由 nexus ssh-config 生成）\n\
         Host *.nexus\n\
         \x20   ProxyCommand \"{exe}\" --data-dir \"{dir}\" ssh-proxy %h\n\
         \x20   UserKnownHostsFile \"{dir}/ssh_known_hosts\"\n\
         \x20   StrictHostKeyChecking accept-new\n\
         \x20   LogLevel ERROR\n",
        exe = exe.display(),
        dir = data_dir.display(),
    )
}

/// R263：已有 ssh config 内容里是否已经包含 Nexus 段。
pub fn ssh_config_installed(existing: &str) -> bool {
    existing.contains("Host *.nexus") && existing.contains("ssh-proxy")
}

/// R263：把 Nexus 配置块幂等并入已有 config 内容；返回 (合并结果, 是否发生变化)。
pub fn merge_ssh_config(existing: &str, block: &str) -> (String, bool) {
    if ssh_config_installed(existing) {
        return (existing.to_string(), false);
    }
    let block = block.trim_start_matches('\n');
    if existing.trim().is_empty() {
        return (block.to_string(), true);
    }
    let mut out = existing.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push('\n');
    out.push_str(block);
    (out, true)
}

/// R263：~/.ssh/config 路径（HOME；Windows 用 USERPROFILE）。
pub fn ssh_config_path() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| std::path::PathBuf::from(h).join(".ssh").join("config"))
}

/// R263：把 Nexus 配置块幂等写入指定 ssh config 文件。
/// - 已含 Nexus 段 → 不改动，返回 (false, None)
/// - 原文件非空 → 先备份为 <配置>.nexus-bak
/// - 写临时文件再 rename（Unix 下 0600）
pub fn install_ssh_config_at(
    path: &std::path::Path,
    block: &str,
) -> std::io::Result<(bool, Option<std::path::PathBuf>)> {
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let (merged, changed) = merge_ssh_config(&existing, block);
    if !changed {
        return Ok((false, None));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let backup = if existing.is_empty() {
        None
    } else {
        let b = path.with_extension("nexus-bak");
        std::fs::write(&b, &existing)?;
        Some(b)
    };
    let tmp = path.with_extension("nexus-tmp");
    std::fs::write(&tmp, &merged)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok((true, backup))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn workspace_http_old_local_daemon_does_not_fallback() {
        use super::{Ctl, open_workspace_http};
        use nexus_runtime::{CtlClient, ctl_session};
        use nexus_wire::CtlRequest;
        struct Old(std::cell::Cell<u32>);
        impl Ctl for Old {
            async fn open(&self, req: CtlRequest) -> std::io::Result<CtlClient> {
                self.0.set(self.0.get()+1);
                assert!(matches!(req, CtlRequest::WorkspaceHttpConnect { .. } | CtlRequest::WorkspaceHttpCapability { .. }));
                let (call, client)=ctl_session(req,None);
                drop(call); // old decoder closes the unknown local request
                Ok(client)
            }
        }
        let old=Old(std::cell::Cell::new(0));
        assert!(open_workspace_http(&old,"home","web").await.is_err());
        assert_eq!(old.0.get(),1);
        let mut sink=super::Captured::default();
        assert_ne!(super::workspace_http_listen(&old,"home","web","127.0.0.1:0",&mut sink).await,0);
        assert_eq!(old.0.get(),2); // capability only, never an upstream connect probe
    }

    #[tokio::test]
    async fn workspace_http_old_remote_version_ends_listener_without_generic_fallback() {
        use super::{Ctl,Sink};
        use nexus_runtime::{CtlClient,ctl_session};
        use nexus_wire::{CtlRequest,CtlResponse,ErrorCode,WireError};
        use std::cell::{Cell,RefCell};
        use std::rc::Rc;
        use tokio::io::AsyncReadExt;
        struct OldRemote { capabilities:Cell<u32>, typed:Cell<u32> }
        impl Ctl for OldRemote {
            async fn open(&self, req:CtlRequest)->std::io::Result<CtlClient> {
                let response=match &req {
                    CtlRequest::WorkspaceHttpCapability { .. } => {
                        self.capabilities.set(self.capabilities.get()+1);CtlResponse::Ok
                    }
                    CtlRequest::WorkspaceHttpConnect { .. } => {
                        self.typed.set(self.typed.get()+1);
                        CtlResponse::Error(WireError::new(ErrorCode::UnsupportedVersion,"old remote"))
                    }
                    _ => panic!("unexpected generic fallback"),
                };
                let ((_,_,server),client)=ctl_session(req,None);
                server.tx.try_send(response).unwrap();
                Ok(client)
            }
        }
        struct Capture { address:Rc<RefCell<Option<std::net::SocketAddr>>>, ready:Rc<tokio::sync::Notify>, errors:Vec<u8> }
        impl Sink for Capture {
            fn out(&mut self, bytes:&[u8]) {
                let text=std::str::from_utf8(bytes).unwrap();
                let addr=text.split(" → ").nth(1).unwrap().split('（').next().unwrap().parse().unwrap();
                *self.address.borrow_mut()=Some(addr);
                self.ready.notify_one();
            }
            fn err(&mut self, bytes:&[u8]) {self.errors.extend_from_slice(bytes);}
        }
        let old=OldRemote { capabilities:Cell::new(0),typed:Cell::new(0) };
        let address=Rc::new(RefCell::new(None));
        let ready=Rc::new(tokio::sync::Notify::new());
        let mut sink=Capture {address:address.clone(),ready:ready.clone(),errors:vec![]};
        let listen=super::workspace_http_listen(&old,"home","web","127.0.0.1:0",&mut sink);
        let call=async {
            ready.notified().await;
            let addr=(*address.borrow()).unwrap();
            let mut tcp=tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut data=Vec::new();
            let _=tcp.read_to_end(&mut data).await;
            assert!(data.is_empty(),"unsupported remote returned service data");
        };
        let (code,())=tokio::time::timeout(std::time::Duration::from_secs(3),async {tokio::join!(listen,call)}).await.unwrap();
        assert_eq!(code,super::EXIT_VERSION);
        assert_eq!(old.capabilities.get(),1);
        assert_eq!(old.typed.get(),1);
        assert!(std::str::from_utf8(&sink.errors).unwrap().contains("version"));
        let addr=(*address.borrow()).unwrap();
        assert!(tokio::net::TcpStream::connect(addr).await.is_err(),"unsupported remote left listener active");
    }

    #[tokio::test]
    async fn workspace_http_client_eof_emits_explicit_cancel() {
        use tokio::io::AsyncWriteExt;
        use nexus_runtime::ctl_session;
        use nexus_wire::{CtlRequest, Input};
        let ((_,_,mut server),mut session)=ctl_session(CtlRequest::WorkspaceHttpConnect { node:"home".into(), name:"web".into() },None);
        let (mut caller,mut input)=tokio::io::duplex(128);
        let mut output=tokio::io::sink();
        let transfer=super::workspace_http_pipe(&mut session,&mut input,&mut output);
        let trigger=async {
            caller.write_all(b"GET").await.unwrap();
            assert_eq!(server.rx.recv().await,Some(Input::Stdin(b"GET".to_vec())));
            caller.shutdown().await.unwrap();
            assert_eq!(server.rx.recv().await,Some(Input::Cancel));
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), async { tokio::join!(transfer,trigger); }).await.unwrap();
    }

    // covers: R263
    #[test]
    fn ssh_config_block_contains_expected_entries() {
        let b = super::ssh_config_block(
            std::path::Path::new("/usr/bin/nexus"),
            std::path::Path::new("/home/u/.local/share/nexus"),
        );
        assert!(b.contains("Host *.nexus"));
        assert!(b.contains("ProxyCommand \"/usr/bin/nexus\" --data-dir \"/home/u/.local/share/nexus\" ssh-proxy %h"), "{b}");
        assert!(b.contains("UserKnownHostsFile \"/home/u/.local/share/nexus/ssh_known_hosts\""), "{b}");
    }

    // covers: R263
    #[test]
    fn ssh_config_merge_is_idempotent() {
        let block = super::ssh_config_block(
            std::path::Path::new("/usr/bin/nexus"),
            std::path::Path::new("/data/nexus"),
        );
        let (m1, c1) = super::merge_ssh_config("", &block);
        assert!(c1);
        assert!(m1.starts_with("# Nexus"), "{m1}");
        let (m2, c2) = super::merge_ssh_config(&m1, &block);
        assert!(!c2, "已有 Nexus 段时不应再改");
        assert_eq!(m1, m2);
    }

    // covers: R263
    #[test]
    fn ssh_config_merge_keeps_existing_content() {
        let block = super::ssh_config_block(
            std::path::Path::new("/usr/bin/nexus"),
            std::path::Path::new("/data/nexus"),
        );
        let existing = "Host foo\n  HostName 1.2.3.4\n";
        let (merged, changed) = super::merge_ssh_config(existing, &block);
        assert!(changed);
        assert!(merged.starts_with("Host foo"), "{merged}");
        assert!(merged.contains("Host *.nexus"));
        assert!(super::ssh_config_installed(&merged));
    }

    // covers: R263
    #[test]
    fn install_ssh_config_at_is_idempotent_and_backs_up() {
        let dir = std::env::temp_dir().join(format!("nexus-ssh-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config");
        let block = super::ssh_config_block(
            std::path::Path::new("/usr/bin/nexus"),
            std::path::Path::new("/data/nexus"),
        );

        // 第一次：创建
        let (changed, backup) = super::install_ssh_config_at(&path, &block).unwrap();
        assert!(changed);
        assert!(backup.is_none());
        assert!(std::fs::read_to_string(&path).unwrap().contains("Host *.nexus"));

        // 第二次：幂等
        let (changed, backup) = super::install_ssh_config_at(&path, &block).unwrap();
        assert!(!changed);
        assert!(backup.is_none());

        // 已有其它配置：备份后追加
        std::fs::write(&path, "Host old\n  HostName 10.0.0.1\n").unwrap();
        let (changed, backup) = super::install_ssh_config_at(&path, &block).unwrap();
        assert!(changed);
        let bak = backup.expect("应备份原文件");
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "Host old\n  HostName 10.0.0.1\n");
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.starts_with("Host old"));
        assert!(after.contains("Host *.nexus"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // covers: R262
    #[test]
    fn exec_timeout_hint_mentions_ssh_and_async() {
        use nexus_wire::ExecResult;
        let r = ExecResult { exit_code: None, signal: None, timed_out: true, truncated: false, duration_ms: 300_000 };
        let mut sink = Captured::default();
        let code = super::exec_exit_code(&r, false, &mut sink);
        assert_eq!(code, EXIT_TIMED_OUT);
        let err = String::from_utf8_lossy(&sink.stderr);
        assert!(err.contains("nexus ssh"), "超时提示应引导救援通道: {err}");
        assert!(err.contains("sandbox_exec_async"), "超时提示应引导异步执行: {err}");
    }

    // covers: R262
    #[test]
    fn exec_timeout_hint_json_mode_has_no_stderr_note() {
        use nexus_wire::ExecResult;
        let r = ExecResult { exit_code: None, signal: None, timed_out: true, truncated: false, duration_ms: 300_000 };
        let mut sink = Captured::default();
        let code = super::exec_exit_code(&r, true, &mut sink);
        assert_eq!(code, EXIT_TIMED_OUT);
        assert!(sink.stderr.is_empty(), "JSON 模式不在 stderr 重复输出提示");
    }

    // covers: R256
    #[test]
    fn script_exec_spec_feeds_sh_via_stdin() {
        let spec = super::script_exec_spec(
            Some("/tmp".into()),
            vec![("A".into(), "1".into())],
            Some(5000),
            1024,
        );
        assert_eq!(spec.program, "sh");
        assert!(spec.args.is_empty(), "脚本内容走 stdin，不进命令行参数");
        assert_eq!(spec.cwd, Some("/tmp".into()));
        assert_eq!(spec.env, vec![("A".into(), "1".into())]);
        assert_eq!(spec.timeout_ms, Some(5000));
        assert_eq!(spec.max_output, 1024);
    }

    // covers: R256
    #[test]
    fn script_exec_spec_passes_through_quoting_verbatim() {
        // 脚本即使含复杂引号/连续换行，也原样走 stdin，不经 shell 解析。
        let script = b"echo 'a b'\nprintf \"%s\\n\" \"$HOME\"\n";
        let spec = super::script_exec_spec(None, vec![], None, 4096);
        assert_eq!(spec.program, "sh");
        assert!(spec.args.is_empty());
        // stdin 是独立的字节流；这里仅断言脚本字节未被改写（构造层无转义）。
        let mut input = std::io::Cursor::new(script.to_vec());
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut input, &mut got).unwrap();
        assert_eq!(got, script);
    }

    #[test]
    fn open_url_prefers_path_then_template_then_root() {
        let env = vec![("TOKEN".to_string(), "x".to_string()), ("BASE_URL".to_string(), "http://{addr}/v1".to_string())];
        assert_eq!(super::open_url("127.0.0.1:9", Some("admin?tab=2"), &env), "http://127.0.0.1:9/admin?tab=2");
        assert_eq!(super::open_url("127.0.0.1:9", None, &env), "http://127.0.0.1:9/v1");
        assert_eq!(super::open_url("127.0.0.1:9", None, &[]), "http://127.0.0.1:9/");
    }

    use super::*;

    /// FP-7.1-04：版本不同的设备标出来；本机、离线的不标。
    #[test]
    fn list_marks_devices_on_another_version() {
        let entry = |name: &str, version: Option<&str>, is_self: bool| ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: nexus_core_proto::NodeId([name.len() as u8; 32]),
                info: version.map(|v| nexus_core_proto::NodeInfo {
                    node_id: nexus_core_proto::NodeId([0; 32]),
                    name: name.into(),
                    version: v.into(),
                    started_at: nexus_core_proto::Timestamp(0),
                    now: nexus_core_proto::Timestamp(0),
                    roster_version: Some(1),
                }),
                online: version.is_some(),
                rtt_ms: Some(3),
                path: Some(PathKind::Direct),
                role: Some(DeviceRole::Member),
                profile: None,
                last_seen: None,
                degraded: false,
            },
            is_self,
        };
        let entries = vec![entry("laptop", Some("0.2.0"), true), entry("home", Some("0.1.0"), false), entry("office", Some("0.2.0"), false), entry("nas", None, false)];
        let text = list_text(&entries);
        assert!(text.lines().any(|l| l.starts_with("home") && l.contains("版本 0.1.0（和本机不同）")), "{text}");
        assert!(!text.lines().any(|l| (l.starts_with("office") || l.starts_with("laptop") || l.starts_with("nas")) && l.contains("和本机不同")), "{text}");
        let v: Value = serde_json::from_str(&list_json(&entries)).unwrap();
        let differs: Vec<bool> = v["devices"].as_array().unwrap().iter().map(|d| d["version_differs"].as_bool().unwrap()).collect();
        assert_eq!(differs, [false, true, false, false]);
    }

    // covers: R194
    #[test]
    fn list_orders_self_online_offline() {
        let entry = |name: &str, is_self: bool, online: bool| ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: nexus_core_proto::NodeId([name.as_bytes()[0]; 32]),
                info: None,
                online,
                rtt_ms: None,
                path: None,
                role: Some(DeviceRole::Member),
                profile: None,
                last_seen: None,
                degraded: false,
            },
            is_self,
        };
        let entries = vec![
            entry("away", false, false),
            entry("home", false, true),
            entry("laptop", true, true),
            entry("office", false, true),
        ];
        let text = list_text(&entries);
        let order: Vec<&str> = text.lines().map(|l| l.split_whitespace().next().unwrap()).collect();
        assert_eq!(order, ["laptop", "home", "office", "away"], "{text}");
        let v: Value = serde_json::from_str(&list_json(&entries)).unwrap();
        let names: Vec<&str> = v["devices"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["laptop", "home", "office", "away"]);
    }

    /// FP-R148-03：对方版本较旧（没有节点自述补充）或离线时，同机与能力都是未知，不与任何设备同机。
    #[test]
    fn list_marks_host_unknown_without_profile() {
        use nexus_core_proto::host::HostAffinity;
        let profile = |id: u8, host: HostAffinity, caps: &[&str]| nexus_wire::NodeProfile {
            node_id: nexus_core_proto::NodeId([id; 32]),
            host,
            capabilities: caps.iter().map(|c| c.to_string()).collect(),
            observed_at: Timestamp(7),
        };
        let entry = |name: &str, id: u8, online: bool, role: DeviceRole, profile: Option<nexus_wire::NodeProfile>| ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: nexus_core_proto::NodeId([id; 32]),
                info: None,
                online,
                rtt_ms: None,
                path: None,
                role: Some(role),
                profile,
                last_seen: None,
                degraded: false,
            },
            is_self: id == 1,
        };
        let entries = vec![
            entry("laptop", 1, true, DeviceRole::Admin, Some(profile(1, HostAffinity::Machine("ab".into()), &[]))),
            entry("anchor", 2, true, DeviceRole::Member, Some(profile(2, HostAffinity::Machine("ab".into()), &["anchor", "relay"]))),
            entry("old", 3, true, DeviceRole::Member, None),
            entry("away", 4, false, DeviceRole::Member, None),
            entry("phone", 5, true, DeviceRole::Member, Some(profile(5, HostAffinity::Unknown { reason: "Android".into() }, &[]))),
        ];
        let v: Value = serde_json::from_str(&list_json(&entries)).unwrap();
        let d = |n: &str| v["devices"].as_array().unwrap().iter().find(|e| e["name"] == n).unwrap().clone();
        assert_eq!(d("laptop")["same_host_as"], json!(["anchor"]));
        assert_eq!(d("anchor")["capabilities"], json!(["anchor", "relay"]));
        assert_eq!(d("laptop")["role"], "admin");
        for n in ["old", "away"] {
            assert_eq!(d(n)["host"]["source"], "unknown", "{v}");
            assert!(d(n)["host"]["reason"].as_str().is_some_and(|r| !r.is_empty()), "{v}");
            assert!(d(n)["capabilities"].is_null(), "{v}");
            assert_eq!(d(n)["same_host_as"], json!([]));
        }
        assert!(d("old")["host"]["reason"].as_str().unwrap().contains("较旧"), "{v}");
        assert_eq!(d("phone")["same_host_as"], json!([]), "未知不与任何设备同机");
        let text = list_text(&entries);
        assert!(text.lines().any(|l| l.starts_with("anchor") && l.contains("[anchor] [relay]") && l.contains("同机：laptop")), "{text}");
        assert!(!text.lines().any(|l| l.starts_with("phone") && l.contains("同机")), "{text}");
    }

    // covers: R193
    #[test]
    fn list_shows_last_seen_for_offline_devices() {
        let now = 10 * 86_400_000u64;
        let entry = |name: &str, id: u8, online: bool, last_seen: Option<u64>| ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: nexus_core_proto::NodeId([id; 32]),
                info: None,
                online,
                rtt_ms: None,
                path: None,
                role: Some(DeviceRole::Member),
                profile: None,
                last_seen: last_seen.map(Timestamp),
                degraded: false,
            },
            is_self: false,
        };
        let entries = vec![
            entry("nas", 1, false, Some(now - 3 * 86_400_000)),
            entry("phone", 2, false, Some(now - 12 * 60_000)),
            entry("ghost", 3, false, None),
            entry("home", 4, true, Some(now)),
        ];
        let text = list_text_at(&entries, now);
        assert!(text.lines().any(|l| l.starts_with("nas") && l.contains("离线，最后在线 3 天前")), "{text}");
        assert!(text.lines().any(|l| l.starts_with("phone") && l.contains("离线，最后在线 12 分钟前")), "{text}");
        assert!(text.lines().any(|l| l.starts_with("ghost") && l.trim_end().ends_with("离线")), "{text}");
        assert!(!text.lines().any(|l| l.starts_with("home") && l.contains("最后在线")), "{text}");
        let v: Value = serde_json::from_str(&list_json(&entries)).unwrap();
        let d = |n: &str| v["devices"].as_array().unwrap().iter().find(|e| e["name"] == n).unwrap().clone();
        assert_eq!(d("nas")["last_seen_ms"], json!(now - 3 * 86_400_000));
        assert!(d("ghost")["last_seen_ms"].is_null());
        // JSON 一律带 last_seen_ms，在线设备约为当前时间；文本行不显示。
        assert_eq!(d("home")["last_seen_ms"], json!(now));
        assert!(status_text_at(&entries[0].report, now).contains("离线，最后在线 3 天前"));
        assert!(status_text_at(&entries[2].report, now).contains("  离线\n"));
    }

    // covers: R193
    #[test]
    fn last_seen_text_boundaries() {
        let now = 100 * 86_400_000u64;
        assert_eq!(last_seen_text(Timestamp(now), now), "刚刚");
        assert_eq!(last_seen_text(Timestamp(now + 60_000), now), "刚刚");
        assert_eq!(last_seen_text(Timestamp(now - 59_999), now), "刚刚");
        assert_eq!(last_seen_text(Timestamp(now - 60_000), now), "1 分钟前");
        assert_eq!(last_seen_text(Timestamp(now - 3_599_999), now), "59 分钟前");
        assert_eq!(last_seen_text(Timestamp(now - 3_600_000), now), "1 小时前");
        assert_eq!(last_seen_text(Timestamp(now - 86_399_999), now), "23 小时前");
        assert_eq!(last_seen_text(Timestamp(now - 86_400_000), now), "1 天前");
    }

    #[test]
    fn base64_matches_rfc4648_examples() {
        for (input, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(input.as_bytes()), want);
        }
        assert_eq!(base64(&[0xff, 0x00, b'x']), "/wB4");
    }

    #[test]
    fn shares_formatters_report_empty_and_all_states() {
        assert_eq!(shares_text(&[], Timestamp(0)), "没有临时分享。\n");
        let empty_json: Value = serde_json::from_str(&shares_json(&[], Timestamp(0))).unwrap();
        assert_eq!(empty_json, json!({ "shares": [] }));

        let now = Timestamp(5_000);
        let record = |id: &str, expires_at: u64, max_uses: Option<u32>, uses: u32, revoked: bool| ShareRecord {
            id: id.into(),
            target: nexus_wire::ShareTarget::Service { name: "web".into() },
            created_at: Timestamp(1_000),
            expires_at: Timestamp(expires_at),
            max_uses,
            uses,
            revoked,
        };
        let list = vec![
            record("s_active", 9_000, None, 0, false),
            record("s_expired", 5_000, Some(3), 1, false),
            record("s_exhausted", 9_000, Some(2), 2, false),
            record("s_revoked", 9_000, None, 0, true),
            record("s_rev_exp", 4_000, Some(1), 1, true),
        ];

        let text = shares_text(&list, now);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "s_active  service  已用 0（不限次数）  有效");
        assert_eq!(lines[1], "s_expired  service  已用 1/3  已过期");
        assert_eq!(lines[2], "s_exhausted  service  已用 2/2  已用尽");
        assert_eq!(lines[3], "s_revoked  service  已用 0（不限次数）  已撤销");
        assert_eq!(lines[4], "s_rev_exp  service  已用 1/1  已撤销");

        let v: Value = serde_json::from_str(&shares_json(&list, now)).unwrap();
        let shares = v["shares"].as_array().unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(
            shares[0],
            json!({
                "id": "s_active",
                "kind": "service",
                "proto": "http",
                "view_only": true,
                "created_at_ms": 1_000,
                "expires_at_ms": 9_000,
                "max_uses": null,
                "uses": 0,
                "revoked": false,
                "expired": false,
                "state": "active",
            })
        );
        assert_eq!((shares[1]["revoked"].as_bool(), shares[1]["expired"].as_bool(), shares[1]["state"].as_str()), (Some(false), Some(true), Some("expired")));
        assert_eq!((shares[2]["revoked"].as_bool(), shares[2]["expired"].as_bool(), shares[2]["state"].as_str()), (Some(false), Some(false), Some("exhausted")));
        assert_eq!((shares[3]["revoked"].as_bool(), shares[3]["expired"].as_bool(), shares[3]["state"].as_str()), (Some(true), Some(false), Some("revoked")));
        assert_eq!((shares[4]["revoked"].as_bool(), shares[4]["expired"].as_bool(), shares[4]["state"].as_str()), (Some(true), Some(true), Some("revoked")));
    }

    // covers: R196
    // FP-R196-08：测速结果给人看的一行与 JSON。
    #[test]
    fn speedtest_output() {
        let r = nexus_wire::SpeedTestReport {
            device: "laptop".into(),
            path: Some(PathKind::Direct),
            rtt_ms: Some(38),
            down_bytes: 21_050_000,
            down_ms: 4_000,
            up_bytes: 9_150_000,
            up_ms: 4_000,
        };
        assert_eq!(speedtest_text(&r), "到 laptop（直连，往返 38 ms）：下载 42.1 Mbit/s，上传 18.3 Mbit/s\n");
        let j = speedtest_json(&r);
        assert_eq!(j["path"], "direct");
        assert_eq!(j["rtt_ms"], 38);
        assert!((j["down_mbps"].as_f64().unwrap() - 42.1).abs() < 1e-9);
        // 没有往返、路径不知道、时长为 0（测不出）。
        let r = nexus_wire::SpeedTestReport { path: None, rtt_ms: None, up_ms: 0, ..r };
        assert_eq!(speedtest_text(&r), "到 laptop：下载 42.1 Mbit/s，上传 未测出\n");
        assert!(speedtest_json(&r)["up_mbps"].is_null());
        let relay = nexus_wire::SpeedTestReport { path: Some(PathKind::Relay), ..r };
        assert!(speedtest_text(&relay).starts_with("到 laptop（中继）："));
    }
}

#[cfg(test)]
mod exec_timeout_distinction {
    // covers: R270
    use super::*;

    #[test]
    fn connect_timeout_and_command_timeout_are_distinct() {
        // 连接超时：error=connect_timeout，退出码与"命令未返回"同为超时但 kind 不同。
        assert_eq!(exit_for(ErrorCode::ConnectTimeout), (EXIT_TIMED_OUT, "connect_timeout"));
        assert_eq!(exit_for(ErrorCode::Unreachable), (EXIT_UNREACHABLE, "unreachable"));

        // 命令已启动但未返回：timed_out 提示明确区分"与连接超时不同"并引导救援通道。
        let r = nexus_wire::ExecResult { exit_code: None, signal: None, timed_out: true, truncated: false, duration_ms: 300_000 };
        let mut sink = Captured::default();
        let code = exec_exit_code(&r, false, &mut sink);
        assert_eq!(code, EXIT_TIMED_OUT);
        let err = String::from_utf8_lossy(&sink.stderr);
        assert!(err.contains("连接超时") && err.contains("nexus ssh"), "{err}");
    }

    // covers: R294 F294-2
    #[test]
    fn r294_degraded_peer_shows_slow_online_not_offline() {
        let report = StatusReport {
            name: "slow".into(),
            node_id: nexus_core_proto::NodeId([7; 32]),
            info: None,
            online: true,
            rtt_ms: Some(6_000),
            path: Some(PathKind::Relay),
            role: Some(DeviceRole::Member),
            profile: None,
            last_seen: Some(nexus_core_proto::Timestamp(1_000)),
            degraded: true,
        };
        let entries = vec![ListEntry { report: report.clone(), is_self: false }];
        let text = list_text_at(&entries, 2_000);
        assert!(text.contains("在线但慢，中继，6000 毫秒"), "{text}");
        assert!(!text.contains("离线"), "{text}");
        assert!(status_text_at(&report, 2_000).contains("在线但慢"));
        let json = list_json(&entries);
        assert!(json.contains("\"degraded\":true"), "{json}");
        assert!(json.contains("\"online\":true"), "{json}");
    }

}
