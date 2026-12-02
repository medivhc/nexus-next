//! daemon 系统级保活安装（R146）：`nexus daemon install / uninstall / status`。
//!
//! 生成服务定义（systemd 单元、launchd plist、计划任务 XML）的都是纯函数；调用 `systemctl` /
//! `launchctl` / `schtasks` 的部分经 [`Runner`]，`NEXUS_SERVICE_MANAGER_DRY_RUN=1` 时只记录不执行。
//! 功能点见 docs/feature-points/daemon-autostart.md。

use crate::{fail, Cli, Cmd, Sink, EXIT_INTERNAL, EXIT_USAGE, JSON_SCHEMA};
use clap::Subcommand;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};

/// `nexus daemon` 的子命令。没有子命令时 `nexus daemon` 照旧在前台运行常驻程序。
#[derive(Subcommand, Debug, Clone)]
pub enum DaemonAction {
    /// 把常驻程序交给系统的服务管理器：开机/登录自启，异常退出后自动重启（Linux systemd、macOS launchd、
    /// Windows 计划任务）。之后的参数原样作为常驻程序的启动参数，例如
    /// `nexus daemon install --name home --relay-only`；重复安装会更新为新参数
    Install {
        /// 装在当前账号下（默认）：Linux systemd --user、macOS LaunchAgent、Windows 登录时启动
        #[arg(long, conflicts_with = "system")]
        user: bool,
        /// 装成系统级服务（需要 root/管理员）：Linux /etc/systemd/system、macOS LaunchDaemon、Windows 开机启动
        #[arg(long)]
        system: bool,
        #[arg(long)]
        json: bool,
        /// 常驻程序的启动参数（同 `nexus daemon` 的选项）
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "常驻程序参数")]
        args: Vec<String>,
    },
    /// 停止并移除 `nexus daemon install` 安装的服务
    Uninstall {
        #[arg(long, conflicts_with = "system")]
        user: bool,
        #[arg(long)]
        system: bool,
        #[arg(long)]
        json: bool,
    },
    /// 查看常驻程序的守护方式与运行状态
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Macos,
    Windows,
}

impl Platform {
    fn native() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Macos
        } else if cfg!(windows) {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }

    fn parse(s: &str) -> Option<Platform> {
        match s {
            "linux" => Some(Platform::Linux),
            "macos" => Some(Platform::Macos),
            "windows" => Some(Platform::Windows),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
}

/// 守护方式的名字：`nexus status` 和 `nexus daemon status` 里显示的就是它。
pub fn manager_name(platform: Platform, scope: Scope) -> &'static str {
    match (platform, scope) {
        (Platform::Linux, Scope::User) => "systemd-user",
        (Platform::Linux, Scope::System) => "systemd-system",
        (Platform::Macos, _) => "launchd",
        (Platform::Windows, _) => "schtasks",
    }
}

pub const SYSTEMD_UNIT: &str = "nexus.service";
pub const LAUNCHD_LABEL: &str = "link.bewith.nexus";
pub const TASK_NAME: &str = "Nexus";
const TASK_FILE: &str = "nexus-task.xml";
const RECORD_FILE: &str = "autostart.json";

/// 运行环境：平台、目录与是否 dry-run。测试用环境变量注入，不碰真实系统。
#[derive(Clone, Debug)]
pub struct Env {
    pub platform: Platform,
    pub dry_run: bool,
    /// `NEXUS_AUTOSTART_DIR`：定义文件写到 `<目录>/user` 或 `<目录>/system`。
    pub dir_override: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub xdg_config: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub uid: u32,
    pub is_root: bool,
    /// Windows 上登录触发器绑定的账号（`域\用户`）。
    pub win_user: Option<String>,
}

impl Env {
    pub fn from_process() -> Env {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        let dry_run = var("NEXUS_SERVICE_MANAGER_DRY_RUN").is_some_and(|v| v != "0");
        // 只在 dry-run 下允许假装成别的平台：真的去调别的平台的服务管理器没有意义。
        let platform = match std::env::var("NEXUS_AUTOSTART_PLATFORM").ok().as_deref().and_then(Platform::parse) {
            Some(p) if dry_run => p,
            _ => Platform::native(),
        };
        let (uid, is_root) = current_uid();
        let win_user = match (std::env::var("USERDOMAIN").ok(), std::env::var("USERNAME").ok()) {
            (Some(d), Some(u)) if !d.is_empty() && !u.is_empty() => Some(format!("{d}\\{u}")),
            (_, Some(u)) if !u.is_empty() => Some(u),
            _ => None,
        };
        Env {
            platform,
            dry_run,
            dir_override: var("NEXUS_AUTOSTART_DIR").map(PathBuf::from),
            home: var("HOME").or_else(|| var("USERPROFILE")).map(PathBuf::from),
            xdg_config: var("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()),
            appdata: var("APPDATA").map(PathBuf::from),
            uid,
            is_root,
            win_user,
        }
    }

    /// 定义文件的位置。
    pub fn definition_path(&self, scope: Scope) -> PathBuf {
        let file = match self.platform {
            Platform::Linux => SYSTEMD_UNIT.to_string(),
            Platform::Macos => format!("{LAUNCHD_LABEL}.plist"),
            Platform::Windows => TASK_FILE.to_string(),
        };
        if let Some(d) = &self.dir_override {
            return d.join(scope.as_str()).join(file);
        }
        let home = self.home.clone().unwrap_or_else(|| PathBuf::from("."));
        let dir = match (self.platform, scope) {
            (Platform::Linux, Scope::User) => {
                self.xdg_config.clone().unwrap_or_else(|| home.join(".config")).join("systemd").join("user")
            }
            (Platform::Linux, Scope::System) => PathBuf::from("/etc/systemd/system"),
            (Platform::Macos, Scope::User) => home.join("Library").join("LaunchAgents"),
            (Platform::Macos, Scope::System) => PathBuf::from("/Library/LaunchDaemons"),
            (Platform::Windows, s) => {
                let base = self.appdata.clone().unwrap_or_else(|| home.join("AppData").join("Roaming"));
                base.join("nexus").join("autostart").join(s.as_str())
            }
        };
        dir.join(file)
    }

    fn launchd_domain(&self, scope: Scope) -> String {
        match scope {
            Scope::User => format!("gui/{}", self.uid),
            Scope::System => "system".into(),
        }
    }
}

/// 当前账号的 uid 和是否 root。核心 crate 禁止 unsafe，问系统的 `id -u`；问不到当作非 root。
#[cfg(unix)]
fn current_uid() -> (u32, bool) {
    let uid = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    match uid {
        Some(u) => (u, u == 0),
        None => (u32::MAX, false),
    }
}

#[cfg(not(unix))]
fn current_uid() -> (u32, bool) {
    (0, false)
}

/// 要安装的东西：可执行文件的绝对路径和它后面的完整参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub scope: Scope,
    /// 日志写到哪里（launchd 用；其他平台由服务管理器收集）。
    pub log: PathBuf,
}

/// 生成定义文件的内容（字节）。计划任务的 XML 用带 BOM 的 UTF-16LE，`schtasks /XML` 才认。
pub fn render(env: &Env, spec: &Spec) -> Vec<u8> {
    match env.platform {
        Platform::Linux => render_systemd(spec).into_bytes(),
        Platform::Macos => render_launchd(spec).into_bytes(),
        Platform::Windows => {
            let text = render_task_xml(spec, env.win_user.as_deref());
            let mut out = vec![0xFF, 0xFE];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
    }
}

fn systemd_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn render_systemd(spec: &Spec) -> String {
    let manager = manager_name(Platform::Linux, spec.scope);
    let exec: Vec<String> =
        std::iter::once(spec.exe.display().to_string()).chain(spec.args.iter().cloned()).map(|a| systemd_quote(&a)).collect();
    let wanted = match spec.scope {
        Scope::User => "default.target",
        Scope::System => "multi-user.target",
    };
    format!(
        "# 由 nexus daemon install 生成（R146）；用 nexus daemon uninstall 移除，重新 install 会覆盖。\n\
         [Unit]\n\
         Description=Nexus 常驻程序\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={}\n\
         Restart=always\n\
         RestartSec=5\n\
         # 只结束常驻程序本身：终端会话的持有进程要在重启服务时留下来（R66）\n\
         KillMode=process\n\
         Environment=NEXUS_SUPERVISOR={manager}\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        exec.join(" ")
    )
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn render_launchd(spec: &Spec) -> String {
    let mut args = String::new();
    for a in std::iter::once(spec.exe.display().to_string()).chain(spec.args.iter().cloned()) {
        args.push_str(&format!("    <string>{}</string>\n", xml_escape(&a)));
    }
    let log = xml_escape(&spec.log.display().to_string());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <!-- 由 nexus daemon install 生成（R146）；用 nexus daemon uninstall 移除 -->\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \x20 <key>Label</key>\n\
         \x20 <string>{LAUNCHD_LABEL}</string>\n\
         \x20 <key>ProgramArguments</key>\n\
         \x20 <array>\n\
         {args}\
         \x20 </array>\n\
         \x20 <key>EnvironmentVariables</key>\n\
         \x20 <dict>\n\
         \x20   <key>NEXUS_SUPERVISOR</key>\n\
         \x20   <string>launchd</string>\n\
         \x20 </dict>\n\
         \x20 <key>RunAtLoad</key>\n\
         \x20 <true/>\n\
         \x20 <key>KeepAlive</key>\n\
         \x20 <true/>\n\
         \x20 <key>ThrottleInterval</key>\n\
         \x20 <integer>5</integer>\n\
         \x20 <key>StandardOutPath</key>\n\
         \x20 <string>{log}</string>\n\
         \x20 <key>StandardErrorPath</key>\n\
         \x20 <string>{log}</string>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// 按 Windows 命令行（CommandLineToArgvW）的规则给一个参数加引号。
pub fn windows_quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            c => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

pub fn render_task_xml(spec: &Spec, user: Option<&str>) -> String {
    let args: Vec<String> = spec.args.iter().map(|a| windows_quote(a)).collect();
    let (trigger, principal) = match spec.scope {
        Scope::User => {
            let uid = user.map(|u| format!("<UserId>{}</UserId>", xml_escape(u))).unwrap_or_default();
            (
                format!("<LogonTrigger><Enabled>true</Enabled>{uid}</LogonTrigger>"),
                format!("<Principal id=\"Author\">{uid}<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>"),
            )
        }
        Scope::System => (
            "<BootTrigger><Enabled>true</Enabled></BootTrigger>".to_string(),
            "<Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>".to_string(),
        ),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo><Description>Nexus 常驻程序（由 nexus daemon install 生成，R146）</Description></RegistrationInfo>\r\n\
         \x20 <Triggers>{trigger}</Triggers>\r\n\
         \x20 <Principals>{principal}</Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\r\n\
         \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
         \x20   <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>\r\n\
         </Task>\r\n",
        xml_escape(&spec.exe.display().to_string()),
        xml_escape(&args.join(" "))
    )
}

/// 要交给服务管理器执行的一条命令。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysCommand {
    pub argv: Vec<String>,
    /// 失败也继续（例如卸载前停止一个本来就没在运行的服务）。
    pub ignore_failure: bool,
}

fn sys(argv: &[&str]) -> SysCommand {
    SysCommand { argv: argv.iter().map(|s| s.to_string()).collect(), ignore_failure: false }
}

fn sys_lenient(argv: &[&str]) -> SysCommand {
    SysCommand { ignore_failure: true, ..sys(argv) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallAction {
    Installed,
    Updated,
    Unchanged,
}

impl InstallAction {
    fn as_str(self) -> &'static str {
        match self {
            InstallAction::Installed => "installed",
            InstallAction::Updated => "updated",
            InstallAction::Unchanged => "unchanged",
        }
    }
}

fn systemctl(scope: Scope, rest: &[&str]) -> Vec<String> {
    let mut v = vec!["systemctl".to_string()];
    if scope == Scope::User {
        v.push("--user".into());
    }
    v.extend(rest.iter().map(|s| s.to_string()));
    v
}

/// 写好定义文件之后要执行的命令。
pub fn install_commands(env: &Env, scope: Scope, action: InstallAction, path: &Path) -> Vec<SysCommand> {
    let p = path.display().to_string();
    match env.platform {
        Platform::Linux => {
            let last = if action == InstallAction::Unchanged { "start" } else { "restart" };
            vec![
                SysCommand { argv: systemctl(scope, &["daemon-reload"]), ignore_failure: false },
                SysCommand { argv: systemctl(scope, &["enable", SYSTEMD_UNIT]), ignore_failure: false },
                SysCommand { argv: systemctl(scope, &[last, SYSTEMD_UNIT]), ignore_failure: false },
            ]
        }
        Platform::Macos => {
            let domain = env.launchd_domain(scope);
            let target = format!("{domain}/{LAUNCHD_LABEL}");
            match action {
                // 已经加载、内容没变：不卸载重来，只确保在运行（kickstart 不带 -k 不会重启运行中的）。
                InstallAction::Unchanged => vec![
                    sys_lenient(&["launchctl", "bootstrap", &domain, &p]),
                    sys(&["launchctl", "kickstart", &target]),
                ],
                _ => vec![sys_lenient(&["launchctl", "bootout", &target]), sys(&["launchctl", "bootstrap", &domain, &p])],
            }
        }
        Platform::Windows => {
            let create = sys(&["schtasks", "/Create", "/TN", TASK_NAME, "/XML", &p, "/F"]);
            let run = sys(&["schtasks", "/Run", "/TN", TASK_NAME]);
            match action {
                InstallAction::Updated => vec![sys_lenient(&["schtasks", "/End", "/TN", TASK_NAME]), create, run],
                _ => vec![create, run],
            }
        }
    }
}

/// 卸载：删除定义文件之前和之后要执行的命令。
pub fn uninstall_commands(env: &Env, scope: Scope) -> (Vec<SysCommand>, Vec<SysCommand>) {
    match env.platform {
        Platform::Linux => (
            vec![SysCommand { argv: systemctl(scope, &["disable", "--now", SYSTEMD_UNIT]), ignore_failure: true }],
            vec![SysCommand { argv: systemctl(scope, &["daemon-reload"]), ignore_failure: true }],
        ),
        Platform::Macos => {
            let target = format!("{}/{LAUNCHD_LABEL}", env.launchd_domain(scope));
            (vec![sys_lenient(&["launchctl", "bootout", &target])], vec![])
        }
        Platform::Windows => (
            vec![sys_lenient(&["schtasks", "/End", "/TN", TASK_NAME]), sys(&["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])],
            vec![],
        ),
    }
}

/// 系统级安装/卸载的权限检查。Windows 交给 schtasks 自己报“拒绝访问”。
pub fn check_scope(platform: Platform, scope: Scope, is_root: bool) -> Result<(), String> {
    if scope == Scope::System && platform != Platform::Windows && !is_root {
        return Err(format!("--system 需要 root 权限（{}）：请用 sudo 运行，或不加 --system 装在当前账号下", manager_name(platform, scope)));
    }
    Ok(())
}

/// 一条命令的结果。
#[derive(Clone, Debug, Default)]
pub struct RunResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// 执行服务管理器命令的地方：真实执行，或只记录（dry-run、测试）。
pub trait Runner {
    fn run(&mut self, argv: &[String]) -> io::Result<RunResult>;
    /// 是否真的执行。dry-run 下状态查询直接记为未知。
    fn executes(&self) -> bool;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&mut self, argv: &[String]) -> io::Result<RunResult> {
        let out = std::process::Command::new(&argv[0]).args(&argv[1..]).output()?;
        Ok(RunResult {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
    fn executes(&self) -> bool {
        true
    }
}

/// 只记录、不执行，命令都当作成功。
#[derive(Default)]
pub struct DryRunner {
    pub calls: Vec<Vec<String>>,
}

impl Runner for DryRunner {
    fn run(&mut self, argv: &[String]) -> io::Result<RunResult> {
        self.calls.push(argv.to_vec());
        Ok(RunResult::default())
    }
    fn executes(&self) -> bool {
        false
    }
}

/// 出错：退出码、错误类别、说明。
#[derive(Debug)]
pub struct Failure {
    pub code: i32,
    pub kind: &'static str,
    pub message: String,
}

fn usage(message: impl Into<String>) -> Failure {
    Failure { code: EXIT_USAGE, kind: "usage", message: message.into() }
}

fn internal(message: impl Into<String>) -> Failure {
    Failure { code: EXIT_INTERNAL, kind: "internal", message: message.into() }
}

/// 依次执行，返回执行过的命令；遇到不允许失败的命令失败就停下。
fn run_all(runner: &mut dyn Runner, cmds: &[SysCommand], done: &mut Vec<Vec<String>>) -> Result<(), Failure> {
    for c in cmds {
        done.push(c.argv.clone());
        match runner.run(&c.argv) {
            Ok(r) if r.code == 0 || c.ignore_failure => {}
            Ok(r) => {
                let why = if r.stderr.trim().is_empty() { r.stdout.trim().to_string() } else { r.stderr.trim().to_string() };
                return Err(internal(format!("{} 失败（退出码 {}）：{why}", c.argv.join(" "), r.code)));
            }
            Err(_) if c.ignore_failure => {}
            Err(e) => return Err(internal(format!("无法执行 {}：{e}", c.argv[0]))),
        }
    }
    Ok(())
}

/// 校验常驻程序参数：必须是 `nexus daemon` 能接受的运行参数。
pub fn validate_daemon_args(args: &[String]) -> Result<(), String> {
    let argv = ["nexus", "daemon"].into_iter().map(String::from).chain(args.iter().cloned());
    let cli = <Cli as clap::Parser>::try_parse_from(argv).map_err(|e| {
        let text = e.render().to_string();
        format!("常驻程序参数不对：{}", text.lines().next().unwrap_or_default())
    })?;
    match cli.cmd {
        Cmd::Daemon { action: Some(_), .. } => Err("常驻程序参数里不能再有 install/uninstall/status".into()),
        Cmd::Daemon { preflight: true, .. } => Err("--preflight 不是运行参数，不能写进服务定义".into()),
        Cmd::Daemon { .. } => Ok(()),
        _ => Err("常驻程序参数不对".into()),
    }
    .and_then(|()| {
        if args.iter().any(|a| a.contains('\n') || a.contains('\r') || a.contains('\0')) {
            Err("常驻程序参数里不能有换行".into())
        } else {
            Ok(())
        }
    })
}

fn has_data_dir(args: &[String]) -> bool {
    args.iter().any(|a| a == "--data-dir" || a.starts_with("--data-dir="))
}

/// 可执行文件后面的完整参数：`[--data-dir <绝对路径>] daemon <参数>`。
pub fn full_args(data_dir: &Path, daemon_args: &[String]) -> Vec<String> {
    let mut v = Vec::new();
    if !has_data_dir(daemon_args) {
        v.push("--data-dir".to_string());
        v.push(data_dir.display().to_string());
    }
    v.push("daemon".into());
    v.extend(daemon_args.iter().cloned());
    v
}

/// 本机已安装的定义：(守护方式, 范围, 定义文件)。用户级优先。
pub fn detect(env: &Env) -> Vec<(&'static str, Scope, PathBuf)> {
    [Scope::User, Scope::System]
        .into_iter()
        .map(|s| (manager_name(env.platform, s), s, env.definition_path(s)))
        .filter(|(_, _, p)| p.exists())
        .collect()
}

/// `nexus status` 用：当前守护方式及其定义文件；没有为 `("none", None)`。
pub fn supervisor() -> (&'static str, Option<PathBuf>) {
    match detect(&Env::from_process()).into_iter().next() {
        Some((m, _, p)) => (m, Some(p)),
        None => ("none", None),
    }
}

fn scope_of(user: bool, system: bool) -> Option<Scope> {
    match (user, system) {
        (_, true) => Some(Scope::System),
        (true, _) => Some(Scope::User),
        _ => None,
    }
}

pub fn install(
    env: &Env,
    runner: &mut dyn Runner,
    scope: Scope,
    exe: &Path,
    data_dir: &Path,
    daemon_args: &[String],
) -> Result<Value, Failure> {
    validate_daemon_args(daemon_args).map_err(usage)?;
    check_scope(env.platform, scope, env.is_root).map_err(usage)?;
    let spec = Spec { exe: exe.to_path_buf(), args: full_args(data_dir, daemon_args), scope, log: data_dir.join("daemon.log") };
    let path = env.definition_path(scope);
    let content = render(env, &spec);
    let action = match std::fs::read(&path) {
        Ok(old) if old == content => InstallAction::Unchanged,
        Ok(_) => InstallAction::Updated,
        Err(_) => InstallAction::Installed,
    };
    if action != InstallAction::Unchanged {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| internal(format!("无法创建目录 {}：{e}", dir.display())))?;
        }
        std::fs::write(&path, &content).map_err(|e| internal(format!("无法写入 {}：{e}", path.display())))?;
    }
    let manager = manager_name(env.platform, scope);
    let record = json!({
        "manager": manager,
        "scope": scope.as_str(),
        "definition_path": path.display().to_string(),
        "exe": exe.display().to_string(),
        "args": spec.args,
        "daemon_args": daemon_args,
    });
    let _ = std::fs::create_dir_all(data_dir);
    if let Err(e) = std::fs::write(data_dir.join(RECORD_FILE), format!("{record:#}\n")) {
        return Err(internal(format!("无法写入安装记录 {}：{e}", data_dir.join(RECORD_FILE).display())));
    }
    let mut done = Vec::new();
    run_all(runner, &install_commands(env, scope, action, &path), &mut done)?;
    let mut hints = Vec::new();
    if env.platform == Platform::Linux && scope == Scope::User {
        hints.push("没有登录会话时也要运行：loginctl enable-linger $USER".to_string());
    }
    hints.push("已经在前台运行的 nexus daemon 请先结束，否则服务里的常驻程序会因数据目录被占用而反复重启".to_string());
    Ok(json!({
        "schema": JSON_SCHEMA,
        "action": action.as_str(),
        "manager": manager,
        "scope": scope.as_str(),
        "definition_path": path.display().to_string(),
        "exe": exe.display().to_string(),
        "args": spec.args,
        "daemon_args": daemon_args,
        "restart": if env.platform == Platform::Windows { "on-failure" } else { "always" },
        "dry_run": !runner.executes(),
        "commands": done,
        "hints": hints,
    }))
}

pub fn uninstall(env: &Env, runner: &mut dyn Runner, scope: Option<Scope>, data_dir: &Path) -> Result<Value, Failure> {
    let installed = detect(env);
    let scope = match scope {
        Some(s) => s,
        None => match installed.as_slice() {
            [] => Scope::User,
            [(_, s, _)] => *s,
            _ => return Err(usage("用户级和系统级都装了：请用 --user 或 --system 指明要卸载哪一个")),
        },
    };
    let manager = manager_name(env.platform, scope);
    let path = env.definition_path(scope);
    let mut done = Vec::new();
    if !path.exists() {
        return Ok(json!({
            "schema": JSON_SCHEMA, "action": "not_installed", "manager": manager, "scope": scope.as_str(),
            "definition_path": path.display().to_string(), "dry_run": !runner.executes(), "commands": done,
        }));
    }
    check_scope(env.platform, scope, env.is_root).map_err(usage)?;
    let (before, after) = uninstall_commands(env, scope);
    run_all(runner, &before, &mut done)?;
    std::fs::remove_file(&path).map_err(|e| internal(format!("无法删除 {}：{e}", path.display())))?;
    run_all(runner, &after, &mut done)?;
    let record = data_dir.join(RECORD_FILE);
    if read_record(data_dir).is_some_and(|r| r["manager"] == manager && r["definition_path"] == path.display().to_string()) {
        let _ = std::fs::remove_file(&record);
    }
    Ok(json!({
        "schema": JSON_SCHEMA, "action": "removed", "manager": manager, "scope": scope.as_str(),
        "definition_path": path.display().to_string(), "dry_run": !runner.executes(), "commands": done,
    }))
}

fn read_record(data_dir: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(data_dir.join(RECORD_FILE)).ok()?).ok()
}

/// 查询运行状态：(active, enabled)，查不到为 "unknown"。
fn query(env: &Env, runner: &mut dyn Runner, scope: Scope, done: &mut Vec<Vec<String>>) -> (String, String) {
    let unknown = || ("unknown".to_string(), "unknown".to_string());
    if !runner.executes() {
        return unknown();
    }
    let mut run = |argv: Vec<String>| {
        done.push(argv.clone());
        runner.run(&argv).ok()
    };
    match env.platform {
        Platform::Linux => {
            let word = |r: Option<RunResult>| {
                r.map(|r| r.stdout.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into())
            };
            let active = word(run(systemctl(scope, &["is-active", SYSTEMD_UNIT])));
            let enabled = word(run(systemctl(scope, &["is-enabled", SYSTEMD_UNIT])));
            (active, enabled)
        }
        Platform::Macos => {
            let target = format!("{}/{LAUNCHD_LABEL}", env.launchd_domain(scope));
            match run(vec!["launchctl".into(), "print".into(), target]) {
                Some(r) if r.code == 0 => {
                    let active = if r.stdout.lines().any(|l| l.trim() == "state = running") { "active" } else { "inactive" };
                    (active.into(), "enabled".into())
                }
                Some(_) => ("inactive".into(), "not-loaded".into()),
                None => unknown(),
            }
        }
        Platform::Windows => {
            let argv = ["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST"].iter().map(|s| s.to_string()).collect();
            match run(argv) {
                Some(r) if r.code == 0 => {
                    let active = if r.stdout.contains("Running") { "active" } else { "unknown" };
                    (active.into(), "enabled".into())
                }
                Some(_) => ("inactive".into(), "not-registered".into()),
                None => unknown(),
            }
        }
    }
}

pub fn status(env: &Env, runner: &mut dyn Runner, data_dir: &Path) -> Value {
    let installed = detect(env);
    let record = read_record(data_dir);
    let mut done = Vec::new();
    let Some((manager, scope, path)) = installed.first().cloned() else {
        return json!({
            "schema": JSON_SCHEMA, "manager": "none", "installed": false, "record": record,
            "dry_run": !runner.executes(), "commands": done,
        });
    };
    let (active, enabled) = query(env, runner, scope, &mut done);
    let also: Vec<&str> = installed.iter().skip(1).map(|(m, _, _)| *m).collect();
    json!({
        "schema": JSON_SCHEMA,
        "manager": manager,
        "scope": scope.as_str(),
        "installed": true,
        "definition_path": path.display().to_string(),
        "active": active,
        "enabled": enabled,
        "also_installed": also,
        "record": record,
        "dry_run": !runner.executes(),
        "commands": done,
    })
}

fn install_text(v: &Value) -> String {
    let verb = match v["action"].as_str() {
        Some("installed") => "已安装",
        Some("updated") => "已更新",
        _ => "已是最新，未改动",
    };
    let mut s = format!(
        "{verb}：{}（{}）\n  启动命令：{} {}\n  异常退出后自动重启（{}）\n",
        v["manager"].as_str().unwrap_or_default(),
        v["definition_path"].as_str().unwrap_or_default(),
        v["exe"].as_str().unwrap_or_default(),
        v["args"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default(),
        v["restart"].as_str().unwrap_or_default(),
    );
    s.push_str(&commands_text(v));
    for h in v["hints"].as_array().into_iter().flatten() {
        s.push_str(&format!("提示：{}\n", h.as_str().unwrap_or_default()));
    }
    s
}

fn commands_text(v: &Value) -> String {
    let cmds: Vec<String> = v["commands"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| c.as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
        .collect();
    if cmds.is_empty() {
        return String::new();
    }
    let head = if v["dry_run"] == true { "（dry-run，未执行）将执行" } else { "已执行" };
    format!("  {head}：\n{}", cmds.iter().map(|c| format!("    {c}\n")).collect::<String>())
}

fn status_text(v: &Value) -> String {
    if v["installed"] != true {
        return "守护方式：无（未安装；nexus daemon install 可安装开机自启与异常重启）\n".into();
    }
    let mut s = format!(
        "守护方式：{}（{}）\n  运行：{}，自启：{}\n",
        v["manager"].as_str().unwrap_or_default(),
        v["definition_path"].as_str().unwrap_or_default(),
        v["active"].as_str().unwrap_or_default(),
        v["enabled"].as_str().unwrap_or_default(),
    );
    if let Some(r) = v["record"].as_object() {
        let args = r.get("args").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "));
        s.push_str(&format!(
            "  启动命令：{} {}\n",
            r.get("exe").and_then(|e| e.as_str()).unwrap_or_default(),
            args.unwrap_or_default()
        ));
    }
    s
}

/// `nexus daemon install/uninstall/status` 的入口。
pub fn run<K: Sink>(action: &DaemonAction, data_dir: &Path, sink: &mut K) -> i32 {
    let env = Env::from_process();
    let mut dry = DryRunner::default();
    let mut real = SystemRunner;
    let runner: &mut dyn Runner = if env.dry_run { &mut dry } else { &mut real };
    let data_dir = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let (result, json) = match action {
        DaemonAction::Install { user, system, json, args } => {
            // 常驻程序没有 --json/--user/--system 选项：写在常驻程序参数之间的也算作 install 自己的。
            let (mut user, mut system, mut json) = (*user, *system, *json);
            let mut daemon_args = Vec::new();
            for a in args {
                match a.as_str() {
                    "--json" => json = true,
                    "--user" => user = true,
                    "--system" => system = true,
                    _ => daemon_args.push(a.clone()),
                }
            }
            if user && system {
                return fail(sink, EXIT_USAGE, "usage", "--user 和 --system 只能选一个");
            }
            let exe = match std::env::current_exe().and_then(std::fs::canonicalize) {
                Ok(p) => p,
                Err(e) => return fail(sink, EXIT_INTERNAL, "internal", &format!("找不到当前 nexus 可执行文件的路径：{e}")),
            };
            let scope = scope_of(user, system).unwrap_or(Scope::User);
            (install(&env, runner, scope, &exe, &data_dir, &daemon_args).map(|v| (install_text(&v), v)), json)
        }
        DaemonAction::Uninstall { user, system, json } => {
            let r = uninstall(&env, runner, scope_of(*user, *system), &data_dir).map(|v| {
                let t = match v["action"].as_str() {
                    Some("removed") => format!(
                        "已停止并移除：{}（{}）\n{}",
                        v["manager"].as_str().unwrap_or_default(),
                        v["definition_path"].as_str().unwrap_or_default(),
                        commands_text(&v)
                    ),
                    _ => "没有安装，无需卸载。\n".to_string(),
                };
                (t, v)
            });
            (r, *json)
        }
        DaemonAction::Status { json } => {
            let v = status(&env, runner, &data_dir);
            (Ok((status_text(&v), v)), *json)
        }
    };
    match result {
        Ok((text, v)) => {
            if json {
                sink.out(format!("{v}\n").as_bytes());
            } else {
                sink.out(text.as_bytes());
            }
            0
        }
        Err(f) => fail(sink, f.code, f.kind, &f.message),
    }
}

#[cfg(test)]
mod tests {
    // covers: R146
    use super::*;

    fn spec(scope: Scope) -> Spec {
        Spec {
            exe: PathBuf::from("/opt/nexus bin/nexus"),
            args: full_args(Path::new("/var/lib/nexus"), &["--name".into(), "50%$x\"y".into()]),
            scope,
            log: PathBuf::from("/var/lib/nexus/daemon.log"),
        }
    }

    fn env(platform: Platform) -> Env {
        Env {
            platform,
            dry_run: true,
            dir_override: None,
            home: Some("/home/u".into()),
            xdg_config: None,
            appdata: Some("C:\\Users\\u\\AppData\\Roaming".into()),
            uid: 501,
            is_root: false,
            win_user: Some("PC\\u".into()),
        }
    }

    #[test]
    fn systemd_unit_quotes_and_restarts() {
        let u = render_systemd(&spec(Scope::User));
        assert!(
            u.contains("ExecStart=\"/opt/nexus bin/nexus\" \"--data-dir\" \"/var/lib/nexus\" \"daemon\" \"--name\" \"50%%$$x\\\"y\""),
            "{u}"
        );
        assert!(u.lines().any(|l| l == "Restart=always"));
        assert!(u.lines().any(|l| l == "WantedBy=default.target"));
        let s = render_systemd(&spec(Scope::System));
        assert!(s.lines().any(|l| l == "WantedBy=multi-user.target"));
        assert!(s.lines().any(|l| l == "Environment=NEXUS_SUPERVISOR=systemd-system"));
    }

    #[test]
    fn launchd_plist_escapes() {
        let p = render_launchd(&spec(Scope::User));
        assert!(p.contains("<string>50%$x&quot;y</string>"), "{p}");
        assert!(p.contains("<key>KeepAlive</key>\n  <true/>"), "{p}");
    }

    #[test]
    fn windows_quoting() {
        assert_eq!(windows_quote("abc"), "abc");
        assert_eq!(windows_quote("a b"), "\"a b\"");
        assert_eq!(windows_quote(""), "\"\"");
        assert_eq!(windows_quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(windows_quote("C:\\dir with space\\"), "\"C:\\dir with space\\\\\"");
        let x = render_task_xml(&spec(Scope::User), Some("PC\\u"));
        assert!(x.contains("<LogonTrigger><Enabled>true</Enabled><UserId>PC\\u</UserId></LogonTrigger>"), "{x}");
        assert!(x.contains("<Arguments>--data-dir /var/lib/nexus daemon --name &quot;50%$x\\&quot;y&quot;</Arguments>"), "{x}");
        let x = render_task_xml(&spec(Scope::System), None);
        assert!(x.contains("<BootTrigger>") && x.contains("S-1-5-18"), "{x}");
    }

    #[test]
    fn default_paths() {
        assert_eq!(env(Platform::Linux).definition_path(Scope::User), PathBuf::from("/home/u/.config/systemd/user/nexus.service"));
        assert_eq!(env(Platform::Linux).definition_path(Scope::System), PathBuf::from("/etc/systemd/system/nexus.service"));
        let mut e = env(Platform::Linux);
        e.xdg_config = Some("/x".into());
        assert_eq!(e.definition_path(Scope::User), PathBuf::from("/x/systemd/user/nexus.service"));
        assert_eq!(
            env(Platform::Macos).definition_path(Scope::User),
            PathBuf::from("/home/u/Library/LaunchAgents/link.bewith.nexus.plist")
        );
        assert_eq!(env(Platform::Macos).definition_path(Scope::System), PathBuf::from("/Library/LaunchDaemons/link.bewith.nexus.plist"));
    }

    #[test]
    fn scope_permissions() {
        assert!(check_scope(Platform::Linux, Scope::User, false).is_ok());
        assert!(check_scope(Platform::Linux, Scope::System, false).unwrap_err().contains("root"));
        assert!(check_scope(Platform::Linux, Scope::System, true).is_ok());
        assert!(check_scope(Platform::Macos, Scope::System, false).is_err());
        assert!(check_scope(Platform::Windows, Scope::System, false).is_ok());
    }

    #[test]
    fn data_dir_not_duplicated() {
        let a = full_args(Path::new("/d"), &["--data-dir".into(), "/e".into()]);
        assert_eq!(a, vec!["daemon", "--data-dir", "/e"]);
    }

    #[test]
    fn validates_args() {
        assert!(validate_daemon_args(&["--name".into(), "x".into()]).is_ok());
        assert!(validate_daemon_args(&["--bogus".into()]).is_err());
        assert!(validate_daemon_args(&["--preflight".into()]).is_err());
        assert!(validate_daemon_args(&["status".into()]).is_err());
        assert!(validate_daemon_args(&["--name".into(), "a\nb".into()]).is_err());
    }

    /// 执行失败时停下并报出命令；允许失败的命令不影响后续。
    #[test]
    fn runner_failure_stops() {
        struct Failing(Vec<Vec<String>>);
        impl Runner for Failing {
            fn run(&mut self, argv: &[String]) -> io::Result<RunResult> {
                self.0.push(argv.to_vec());
                Ok(RunResult { code: 1, stdout: String::new(), stderr: "boom".into() })
            }
            fn executes(&self) -> bool {
                true
            }
        }
        let mut r = Failing(Vec::new());
        let mut done = Vec::new();
        let cmds = vec![sys_lenient(&["a"]), sys(&["b"]), sys(&["c"])];
        let e = run_all(&mut r, &cmds, &mut done).unwrap_err();
        assert!(e.message.contains("b 失败") && e.message.contains("boom"), "{}", e.message);
        assert_eq!(r.0.len(), 2);
    }
}
