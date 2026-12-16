//! daemon 系统级保活安装（R146）：`nexus daemon install / uninstall / status`。
//!
//! 生成服务定义（systemd 单元、launchd plist、计划任务 XML）的都是纯函数；调用 `systemctl` /
//! `launchctl` / `schtasks` 的部分经 [`Runner`]，`NEXUS_SERVICE_MANAGER_DRY_RUN=1` 时只记录不执行。
//! 功能点见 docs/feature-points/daemon-autostart.md。

use crate::{fail, Cli, Cmd, Sink, EXIT_INTERNAL, EXIT_INVALID_STATE, EXIT_USAGE, JSON_SCHEMA};
use clap::Subcommand;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
        /// 本机已有不受服务管理的常驻程序（例如前台运行的 nexus daemon）时，请它退出，再由服务接管
        #[arg(long)]
        replace: bool,
        /// 给服务进程设置的环境变量 KEY=VALUE（可重复，例如 NEXUS_LOCAL_CONTROL_TCP=1）；安装记录只存键名
        #[arg(long = "env", value_name = "KEY=VALUE")]
        env: Vec<String>,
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
    /// 当前系统账号名（linger 检查与提示用）。
    pub user: Option<String>,
    /// systemd 记录 linger 的目录：每个开了 linger 的账号一个同名文件。
    pub linger_dir: PathBuf,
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
        let dir_override = var("NEXUS_AUTOSTART_DIR").map(PathBuf::from);
        let linger_dir = match &dir_override {
            Some(d) => d.join("linger"),
            None => PathBuf::from("/var/lib/systemd/linger"),
        };
        let user = std::env::var("USER").ok().or_else(|| std::env::var("LOGNAME").ok()).filter(|u| !u.is_empty()).or_else(current_user);
        Env {
            platform,
            dry_run,
            dir_override,
            user,
            linger_dir,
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

fn current_user() -> Option<String> {
    if cfg!(windows) {
        return None;
    }
    let out = std::process::Command::new("id").arg("-un").output().ok()?;
    String::from_utf8(out.stdout).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// 用户级 systemd 服务所属账号是否开了 linger（没有登录会话时也运行）。不适用或不知道账号时为 `None`。
pub fn linger(env: &Env) -> Option<bool> {
    if env.platform != Platform::Linux {
        return None;
    }
    Some(env.linger_dir.join(env.user.as_ref()?).exists())
}

/// 用户级 systemd 服务未开 linger 时，可复制执行的下一步。
pub fn next_steps(env: &Env, scope: Scope) -> Vec<String> {
    match (env.platform, scope, linger(env), &env.user) {
        (Platform::Linux, Scope::User, Some(false), Some(u)) => vec![format!("loginctl enable-linger {u}")],
        _ => Vec::new(),
    }
}

/// 要安装的东西：可执行文件的绝对路径和它后面的完整参数。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub scope: Scope,
    /// 日志写到哪里（launchd 用；其他平台由服务管理器收集）。
    pub log: PathBuf,
    /// 透传给服务进程的环境变量（R199）；为空时三个平台的输出与之前逐字节一致。
    pub env: Vec<(String, String)>,
    /// Windows 有 env 时使用的包装脚本（R199）；其它平台或空 env 时为 None。
    pub wrapper: Option<PathBuf>,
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

/// 解析 `--env KEY=VALUE`（R199）：键名是合法环境变量名；值里不能有换行或双引号。
pub fn parse_env_pairs(items: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("--env 的格式应为 KEY=VALUE：{item}"));
        };
        if !env_name_ok(k) {
            return Err(format!("--env 的键名不合法（字母或下划线开头，只含字母、数字、下划线）：{k}"));
        }
        if v.contains(['\n', '\r', '\0', '"']) {
            return Err(format!("--env {k} 的值里不能有换行、回车、NUL 或双引号"));
        }
        out.retain(|(ek, _)| ek != k);
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

fn env_name_ok(k: &str) -> bool {
    let mut chars = k.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Windows 计划任务没有环境注入点（R199）：生成一个 .cmd 包装脚本，先 set 再转调 nexus。
pub fn render_windows_wrapper(spec: &Spec) -> String {
    let mut out = String::from("@echo off\r\n");
    for (k, v) in &spec.env {
        out.push_str(&format!("set \"{k}={}\"\r\n", v.replace('%', "%%")));
    }
    let args: Vec<String> = spec.args.iter().map(|a| windows_quote(a)).collect();
    let line = std::iter::once(format!("\"{}\"", spec.exe.display()))
        .chain(args)
        .collect::<Vec<_>>()
        .join(" ");
    out.push_str(&format!("{line}\r\n"));
    out
}

/// 写文件并尽量收紧权限（R199）：Unix 上 0600；Windows 的 DACL 由 icacls 命令处理。
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 定义文件可能与旧版本权限不同；能设就设，不支持的平台（Windows）忽略。
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// 已安装服务定义里声明的环境变量名（R199，只读键名，供 doctor 与终端环境比较）。
pub fn definition_env_keys(definition: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    if let Ok(text) = std::fs::read_to_string(definition) {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("Environment=") {
                let rest = rest.trim().trim_matches('"');
                if let Some((k, _)) = rest.split_once('=') {
                    keys.push(k.to_string());
                }
            } else if let Some(k) = line.strip_prefix("<key>").and_then(|l| l.strip_suffix("</key>")) {
                if env_name_ok(k) && k.starts_with("NEXUS_") {
                    keys.push(k.to_string());
                }
            }
        }
    }
    // Windows：环境变量在包装脚本里（与定义文件同目录）。
    let wrapper = definition.with_file_name("nexus-service.cmd");
    if let Ok(text) = std::fs::read_to_string(wrapper) {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("set \"") {
                let rest = rest.trim_end_matches('"');
                if let Some((k, _)) = rest.split_once('=') {
                    keys.push(k.to_string());
                }
            }
        }
    }
    keys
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
    // R199：每个 --env 一行 Environment="KEY=VALUE"；没有时输出与之前逐字节一致。
    let env_lines: String = spec
        .env
        .iter()
        .map(|(k, v)| format!("Environment={}\n", systemd_quote(&format!("{k}={v}"))))
        .collect();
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
         {env_lines}\n\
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
    // R199：EnvironmentVariables 里追加 --env；没有时输出与之前逐字节一致。
    let env_lines: String = spec
        .env
        .iter()
        .map(|(k, v)| format!("  <key>{}</key>\n  <string>{}</string>\n", xml_escape(k), xml_escape(v)))
        .collect();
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
         {env_lines}\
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

/// 计划任务的看门狗触发器：每 5 分钟触发一次，任务还在运行时被 `IgnoreNew` 忽略，常驻程序没在运行时重新启动它。
/// `RestartOnFailure` 只管任务启动失败，常驻程序被结束（无论退出码是不是 0）后靠它在 5 分钟内拉起。
const WATCHDOG_TRIGGER: &str = "<TimeTrigger><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>\
<StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>";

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
    // R199：有包装脚本时 Command 指向它，Arguments 留空；没有时与之前相同。
    let (command, arguments) = match &spec.wrapper {
        Some(w) => (w.display().to_string(), String::new()),
        None => (spec.exe.display().to_string(), args.join(" ")),
    };
    let (trigger, principal) = match spec.scope {
        Scope::User => {
            let uid = user.map(|u| format!("<UserId>{}</UserId>", xml_escape(u))).unwrap_or_default();
            (
                format!("<LogonTrigger><Enabled>true</Enabled>{uid}</LogonTrigger>{WATCHDOG_TRIGGER}"),
                format!("<Principal id=\"Author\">{uid}<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>"),
            )
        }
        Scope::System => (
            format!("<BootTrigger><Enabled>true</Enabled></BootTrigger>{WATCHDOG_TRIGGER}"),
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
        xml_escape(&command),
        xml_escape(&arguments)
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

/// 本机当前的守护方式（`nexus status`、`nexus doctor` 用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Supervisor {
    /// `systemd-user`、`systemd-system`、`launchd`、`schtasks` 或 `none`。
    pub manager: &'static str,
    pub definition: Option<PathBuf>,
    /// 用户级 systemd 服务是否开了 linger；不适用时为 `None`。
    pub linger: Option<bool>,
    /// 可复制执行的下一步（例如 `loginctl enable-linger alice`）。
    pub next_steps: Vec<String>,
}

pub fn supervisor_in(env: &Env) -> Supervisor {
    match detect(env).into_iter().next() {
        Some((m, scope, p)) => Supervisor {
            manager: m,
            definition: Some(p),
            linger: if scope == Scope::User { linger(env) } else { None },
            next_steps: next_steps(env, scope),
        },
        None => Supervisor { manager: "none", definition: None, linger: None, next_steps: Vec::new() },
    }
}

/// 只读本机文件判断，不调用服务管理器、不经常驻程序。
pub fn supervisor() -> Supervisor {
    supervisor_in(&Env::from_process())
}

/// 本机控制通道上正在应答的常驻程序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    /// 对端进程号（Unix 上从控制套接字的对端凭据取；拿不到为 `None`）。
    pub pid: Option<u32>,
}

/// 探测数据目录的控制通道上是否有常驻程序。只建立连接，不发请求。
pub fn probe_running(data_dir: &Path) -> Option<Running> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    let sock = data_dir.join("ctl.sock");
    rt.block_on(async move {
        #[cfg(unix)]
        {
            let s = tokio::time::timeout(Duration::from_secs(2), tokio::net::UnixStream::connect(&sock)).await.ok()?.ok()?;
            let pid = s.peer_cred().ok().and_then(|c| c.pid()).and_then(|p| u32::try_from(p).ok());
            Some(Running { pid })
        }
        #[cfg(not(unix))]
        {
            tokio::time::timeout(Duration::from_secs(2), crate::ctl_endpoint::connect(&sock)).await.ok()?.ok()?;
            Some(Running { pid: None })
        }
    })
}

/// 服务管理器眼里这个服务的主进程号。
fn main_pid(env: &Env, runner: &mut dyn Runner, scope: Scope, done: &mut Vec<Vec<String>>) -> Option<u32> {
    let argv = match env.platform {
        Platform::Linux => systemctl(scope, &["show", "-p", "MainPID", "--value", SYSTEMD_UNIT]),
        Platform::Macos => vec!["launchctl".into(), "print".into(), format!("{}/{LAUNCHD_LABEL}", env.launchd_domain(scope))],
        Platform::Windows => return None,
    };
    done.push(argv.clone());
    let r = runner.run(&argv).ok().filter(|r| r.code == 0)?;
    let pid = match env.platform {
        Platform::Macos => r.stdout.lines().find_map(|l| l.trim().strip_prefix("pid = ").map(|v| v.trim().to_string()))?,
        _ => r.stdout.trim().to_string(),
    };
    pid.parse::<u32>().ok().filter(|p| *p > 0)
}

/// 正在运行、却不归这个服务管的常驻程序（例如前台运行的 nexus daemon）。
fn unmanaged(
    env: &Env,
    runner: &mut dyn Runner,
    scope: Scope,
    running: Option<Running>,
    installed: bool,
    done: &mut Vec<Vec<String>>,
) -> Option<Running> {
    let r = running?;
    if !installed {
        return Some(r);
    }
    // dry-run 不查询服务管理器：定义已在，就当作是它管的。
    if !runner.executes() {
        return None;
    }
    match (r.pid, main_pid(env, runner, scope, done)) {
        (Some(p), Some(m)) => (p != m).then_some(r),
        (None, Some(_)) => None,
        (_, None) if env.platform == Platform::Windows => (query(env, runner, scope, done).0 != "active").then_some(r),
        (_, None) => Some(r),
    }
}

/// 把文件恢复成 `old`（没有就删除）。
fn restore(path: &Path, old: Option<&[u8]>) -> io::Result<()> {
    match old {
        Some(b) => std::fs::write(path, b),
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        },
    }
}

/// 恢复旧定义后让服务管理器重新读取（尽力而为）。
fn reload_commands(env: &Env, scope: Scope, path: &Path, had_old: bool) -> Vec<SysCommand> {
    let p = path.display().to_string();
    match env.platform {
        Platform::Linux => vec![SysCommand { argv: systemctl(scope, &["daemon-reload"]), ignore_failure: true }],
        Platform::Macos if had_old => vec![sys_lenient(&["launchctl", "bootstrap", &env.launchd_domain(scope), &p])],
        Platform::Windows if had_old => vec![sys_lenient(&["schtasks", "/Create", "/TN", TASK_NAME, "/XML", &p, "/F"])],
        _ => vec![],
    }
}

fn scope_of(user: bool, system: bool) -> Option<Scope> {
    match (user, system) {
        (_, true) => Some(Scope::System),
        (true, _) => Some(Scope::User),
        _ => None,
    }
}

/// 安装或更新。`running` 是控制通道上探测到的常驻程序；它不归这个服务管时，没有 `replace` 就拒绝，
/// 有 `replace` 就请它退出（`wait_gone` 等它结束）后再交给服务。服务管理器命令失败时回滚定义与安装记录。
#[allow(clippy::too_many_arguments)]
pub fn install(
    env: &Env,
    runner: &mut dyn Runner,
    scope: Scope,
    exe: &Path,
    data_dir: &Path,
    daemon_args: &[String],
    env_pairs: &[(String, String)],
    running: Option<Running>,
    replace: bool,
    wait_gone: &mut dyn FnMut() -> bool,
) -> Result<Value, Failure> {
    validate_daemon_args(daemon_args).map_err(usage)?;
    check_scope(env.platform, scope, env.is_root).map_err(usage)?;
    let path = env.definition_path(scope);
    // R199：Windows 有 env 时用包装脚本（计划任务没有环境注入点）。
    let wrapper = (env.platform == Platform::Windows && !env_pairs.is_empty()).then(|| path.with_file_name("nexus-service.cmd"));
    let spec = Spec {
        exe: exe.to_path_buf(),
        args: full_args(data_dir, daemon_args),
        scope,
        log: data_dir.join("daemon.log"),
        env: env_pairs.to_vec(),
        wrapper: wrapper.clone(),
    };
    let manager = manager_name(env.platform, scope);
    let content = render(env, &spec);
    let old_def = std::fs::read(&path).ok();
    let mut done = Vec::new();

    // 已有不归服务管的常驻程序：两个抢同一个数据目录，服务里的那个会反复重启。
    let mut replaced = None;
    if let Some(r) = unmanaged(env, runner, scope, running, old_def.is_some(), &mut done) {
        let who = match r.pid {
            Some(p) => format!("进程号 {p}"),
            None => "进程号未知".to_string(),
        };
        if !replace {
            return Err(Failure {
                code: EXIT_INVALID_STATE,
                kind: "daemon_running",
                message: format!(
                    "本机已有一个不受 {manager} 管理的常驻程序在运行（{who}，数据目录 {}）。先结束它（在它的终端按 Ctrl+C{}）再安装，\
                     或加 --replace 由 install 请它退出后交给服务",
                    data_dir.display(),
                    r.pid.map(|p| format!("，或 kill {p}")).unwrap_or_default()
                ),
            });
        }
        let Some(pid) = r.pid else {
            return Err(Failure {
                code: EXIT_INVALID_STATE,
                kind: "daemon_running",
                message: "拿不到前台常驻程序的进程号（Windows 上不支持 --replace）：请先手动结束它再安装".into(),
            });
        };
        let kill = match env.platform {
            Platform::Windows => sys(&["taskkill", "/PID", &pid.to_string()]),
            _ => sys(&["kill", "-TERM", &pid.to_string()]),
        };
        run_all(runner, &[kill], &mut done)?;
        if runner.executes() && !wait_gone() {
            return Err(internal(format!("已请前台常驻程序（进程号 {pid}）退出，但它 15 秒内没有结束；未安装")));
        }
        replaced = Some(pid);
    }

    let action = match &old_def {
        Some(old) if *old == content => InstallAction::Unchanged,
        Some(_) => InstallAction::Updated,
        None => InstallAction::Installed,
    };
    let record_path = data_dir.join(RECORD_FILE);
    let old_record = std::fs::read(&record_path).ok();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| internal(format!("无法创建目录 {}：{e}", dir.display())))?;
    }
    // R199：Windows 包装脚本（有 env 时写；没有时清掉之前留下的）与 DACL。
    let mut wrapper_cmds: Vec<SysCommand> = Vec::new();
    if let Some(w) = &wrapper {
        let text = render_windows_wrapper(&spec);
        write_private(w, text.as_bytes()).map_err(|e| internal(format!("无法写入 {}：{e}", w.display())))?;
        let principal = match scope {
            Scope::User => env.win_user.clone().or_else(|| env.user.clone()).unwrap_or_else(|| "USERNAME".into()),
            Scope::System => "SYSTEM".into(),
        };
        wrapper_cmds.push(sys(&[
            "icacls",
            &w.display().to_string(),
            "/inheritance:r",
            "/grant:r",
            &format!("{principal}:F"),
        ]));
    } else if env.platform == Platform::Windows {
        // 之前带 env 装过、这次没带：清掉旧的包装脚本。
        let _ = std::fs::remove_file(path.with_file_name("nexus-service.cmd"));
    }
    if action != InstallAction::Unchanged {
        write_private(&path, &content).map_err(|e| internal(format!("无法写入 {}：{e}", path.display())))?;
    }
    let env_keys: Vec<&str> = env_pairs.iter().map(|(k, _)| k.as_str()).collect();
    let record = json!({
        "manager": manager,
        "scope": scope.as_str(),
        "definition_path": path.display().to_string(),
        "exe": exe.display().to_string(),
        "args": spec.args,
        "daemon_args": daemon_args,
        "env_keys": env_keys,
    });
    let _ = std::fs::create_dir_all(data_dir);
    let wrote_record = std::fs::write(&record_path, format!("{record:#}\n"))
        .map_err(|e| internal(format!("无法写入安装记录 {}：{e}", record_path.display())));
    let mut cmds = wrapper_cmds;
    cmds.extend(install_commands(env, scope, action, &path));
    let result = wrote_record.and_then(|()| run_all(runner, &cmds, &mut done));
    if let Err(mut f) = result {
        // 回滚：定义和安装记录恢复成安装前的样子，再让服务管理器重新读取。
        let def_ok = restore(&path, old_def.as_deref()).is_ok();
        let rec_ok = restore(&record_path, old_record.as_deref()).is_ok();
        let mut ignored = Vec::new();
        let _ = run_all(runner, &reload_commands(env, scope, &path, old_def.is_some()), &mut ignored);
        let what = if old_def.is_some() { "恢复了原来的服务定义" } else { "删除了刚写入的服务定义" };
        if def_ok && rec_ok {
            f.message.push_str(&format!("；已回滚：{what}和安装记录（{}）", path.display()));
        } else {
            f.message.push_str(&format!("；回滚不完整，请检查 {} 与 {}", path.display(), record_path.display()));
        }
        if let Some(pid) = replaced {
            f.message.push_str(&format!("；原来的前台常驻程序（进程号 {pid}）已结束，需要时请重新运行 nexus daemon"));
        }
        return Err(f);
    }
    let steps = next_steps(env, scope);
    let mut hints = Vec::new();
    if !steps.is_empty() {
        hints.push(format!("用户级服务只在你登录期间运行；没有登录会话（无头服务器）时也要运行请执行：{}", steps.join("；")));
    }
    Ok(json!({
        "schema": JSON_SCHEMA,
        "action": action.as_str(),
        "manager": manager,
        "scope": scope.as_str(),
        "definition_path": path.display().to_string(),
        "exe": exe.display().to_string(),
        "args": spec.args,
        "daemon_args": daemon_args,
        "restart": if env.platform == Platform::Windows { "watchdog-5m" } else { "always" },
        "replaced_pid": replaced,
        "linger": if scope == Scope::User { linger(env) } else { None },
        "next_steps": steps,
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
    // R199：Windows 包装脚本随服务定义一并清理。
    let _ = std::fs::remove_file(path.with_file_name("nexus-service.cmd"));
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
        "linger": if scope == Scope::User { linger(env) } else { None },
        "next_steps": next_steps(env, scope),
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
    if let Some(pid) = v["replaced_pid"].as_u64() {
        s.push_str(&format!("  原来的前台常驻程序（进程号 {pid}）已请它退出，改由服务运行\n"));
    }
    s.push_str(&commands_text(v));
    for step in v["next_steps"].as_array().into_iter().flatten() {
        s.push_str(&format!("下一步：{}\n", step.as_str().unwrap_or_default()));
    }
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
    for step in v["next_steps"].as_array().into_iter().flatten() {
        s.push_str(&format!("  下一步：没有登录会话时也运行，请执行 {}\n", step.as_str().unwrap_or_default()));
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
        DaemonAction::Install { user, system, json, replace, env: env_args, args } => {
            let env_pairs = match parse_env_pairs(env_args) {
                Ok(p) => p,
                Err(msg) => return fail(sink, EXIT_USAGE, "usage", &msg),
            };
            // 常驻程序没有 --json/--user/--system/--replace 选项：写在常驻程序参数之间的也算作 install 自己的。
            let (mut user, mut system, mut json, mut replace) = (*user, *system, *json, *replace);
            let mut daemon_args = Vec::new();
            for a in args {
                match a.as_str() {
                    "--json" => json = true,
                    "--user" => user = true,
                    "--system" => system = true,
                    "--replace" => replace = true,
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
            let running = probe_running(&data_dir);
            let mut wait_gone = || {
                for _ in 0..75 {
                    if probe_running(&data_dir).is_none() {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                false
            };
            let r = install(&env, runner, scope, &exe, &data_dir, &daemon_args, &env_pairs, running, replace, &mut wait_gone);
            (r.map(|v| (install_text(&v), v)), json)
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
            env: Vec::new(),
            wrapper: None,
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
            user: Some("u".into()),
            linger_dir: PathBuf::from("/nonexistent/linger"),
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

    /// 按命令返回预设结果的执行器（真实执行模式）。
    struct Scripted<F: FnMut(&[String]) -> RunResult> {
        calls: Vec<Vec<String>>,
        f: F,
    }
    impl<F: FnMut(&[String]) -> RunResult> Runner for Scripted<F> {
        fn run(&mut self, argv: &[String]) -> io::Result<RunResult> {
            self.calls.push(argv.to_vec());
            Ok((self.f)(argv))
        }
        fn executes(&self) -> bool {
            true
        }
    }

    fn tmp_env(dir: &Path) -> Env {
        Env { dir_override: Some(dir.join("units")), linger_dir: dir.join("units/linger"), ..env(Platform::Linux) }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn failed_install_rolls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp_env(tmp.path());
        let data = tmp.path().join("data");
        let exe = Path::new("/usr/bin/nexus");
        let fail_enable = |a: &[String]| RunResult {
            code: if a.iter().any(|x| x == "enable") { 1 } else { 0 },
            stdout: String::new(),
            stderr: "Failed to connect to bus".into(),
        };
        // 新装失败：定义和记录都删掉
        let mut r = Scripted { calls: vec![], f: fail_enable };
        let e = install(&env, &mut r, Scope::User, exe, &data, &args(&["--name", "a"]), &[], None, false, &mut || true).unwrap_err();
        assert!(e.message.contains("已回滚") && e.message.contains("删除了刚写入的服务定义"), "{}", e.message);
        assert!(!env.definition_path(Scope::User).exists());
        assert!(!data.join(RECORD_FILE).exists());
        assert_eq!(r.calls.last().unwrap(), &args(&["systemctl", "--user", "daemon-reload"]), "回滚后重新读取");
        // 更新失败：恢复旧定义和旧记录
        let mut ok = DryRunner::default();
        install(&env, &mut ok, Scope::User, exe, &data, &args(&["--name", "a"]), &[], None, false, &mut || true).unwrap();
        let old_def = std::fs::read(env.definition_path(Scope::User)).unwrap();
        let old_rec = std::fs::read(data.join(RECORD_FILE)).unwrap();
        let mut r = Scripted { calls: vec![], f: fail_enable };
        let e = install(&env, &mut r, Scope::User, exe, &data, &args(&["--name", "b"]), &[], None, false, &mut || true).unwrap_err();
        assert!(e.message.contains("恢复了原来的服务定义"), "{}", e.message);
        assert_eq!(std::fs::read(env.definition_path(Scope::User)).unwrap(), old_def);
        assert_eq!(std::fs::read(data.join(RECORD_FILE)).unwrap(), old_rec);
    }

    #[test]
    fn unmanaged_daemon_is_refused_or_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp_env(tmp.path());
        let data = tmp.path().join("data");
        let exe = Path::new("/usr/bin/nexus");
        let fg = Some(Running { pid: Some(42) });
        let mut dry = DryRunner::default();
        let e = install(&env, &mut dry, Scope::User, exe, &data, &[], &[], fg, false, &mut || true).unwrap_err();
        assert_eq!((e.code, e.kind), (EXIT_INVALID_STATE, "daemon_running"));
        assert!(e.message.contains("--replace") && e.message.contains("kill 42"), "{}", e.message);
        assert!(!env.definition_path(Scope::User).exists(), "拒绝时不写文件");
        assert!(dry.calls.is_empty());
        let v = install(&env, &mut dry, Scope::User, exe, &data, &[], &[], fg, true, &mut || true).unwrap();
        assert_eq!(v["replaced_pid"], 42);
        assert_eq!(dry.calls[0], args(&["kill", "-TERM", "42"]));
        // 真实执行：前台进程 15 秒内不退出 → 不安装
        let tmp2 = tempfile::tempdir().unwrap();
        let env2 = tmp_env(tmp2.path());
        let mut r = Scripted { calls: vec![], f: |_: &[String]| RunResult::default() };
        let e = install(&env2, &mut r, Scope::User, exe, &data, &[], &[], fg, true, &mut || false).unwrap_err();
        assert!(e.message.contains("没有结束"), "{}", e.message);
        assert!(!env2.definition_path(Scope::User).exists());
    }

    #[test]
    fn daemon_run_by_the_service_is_not_a_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp_env(tmp.path());
        let data = tmp.path().join("data");
        let exe = Path::new("/usr/bin/nexus");
        let mut dry = DryRunner::default();
        install(&env, &mut dry, Scope::User, exe, &data, &[], &[], None, false, &mut || true).unwrap();
        let main = |a: &[String]| RunResult {
            code: 0,
            stdout: if a.iter().any(|x| x == "MainPID") { "42\n".into() } else { String::new() },
            stderr: String::new(),
        };
        let mut r = Scripted { calls: vec![], f: main };
        let v = install(&env, &mut r, Scope::User, exe, &data, &[], &[], Some(Running { pid: Some(42) }), false, &mut || true).unwrap();
        assert_eq!(v["action"], "unchanged");
        let mut r = Scripted { calls: vec![], f: main };
        let e = install(&env, &mut r, Scope::User, exe, &data, &[], &[], Some(Running { pid: Some(7) }), false, &mut || true).unwrap_err();
        assert_eq!(e.kind, "daemon_running", "服务在跑 42，控制通道上却是 7：另有前台进程");
    }

    #[test]
    fn linger_next_step() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp_env(tmp.path());
        assert_eq!(next_steps(&env, Scope::User), vec!["loginctl enable-linger u".to_string()]);
        assert!(next_steps(&env, Scope::System).is_empty());
        std::fs::create_dir_all(&env.linger_dir).unwrap();
        std::fs::write(env.linger_dir.join("u"), "").unwrap();
        assert_eq!(linger(&env), Some(true));
        assert!(next_steps(&env, Scope::User).is_empty());
        assert!(next_steps(&Env { platform: Platform::Macos, ..tmp_env(tmp.path()) }, Scope::User).is_empty());
    }

    #[test]
    fn task_has_watchdog_trigger() {
        let x = render_task_xml(&spec(Scope::User), None);
        assert!(x.contains("<TimeTrigger><Repetition><Interval>PT5M</Interval>"), "{x}");
        assert!(x.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"), "{x}");
    }

    #[test]
    fn env_is_written_to_all_three_platforms() {
        // covers: R199
        let mut s = spec(Scope::User);
        // 没有 --env 时不会出现额外 Environment 行（保持原输出）。
        assert!(!render_systemd(&s).contains("Environment=\"FOO="));
        assert!(!render_launchd(&s).contains("<key>FOO</key>"));
        s.env = vec![("FOO".into(), "a b".into()), ("BAR".into(), "1".into())];
        let unit = render_systemd(&s);
        assert!(unit.lines().any(|l| l == "Environment=\"FOO=a b\""), "{unit}");
        assert!(unit.lines().any(|l| l == "Environment=\"BAR=1\""), "{unit}");
        let plist = render_launchd(&s);
        assert!(plist.contains("<key>FOO</key>\n  <string>a b</string>"), "{plist}");
        assert!(plist.contains("<key>BAR</key>\n  <string>1</string>"), "{plist}");
        // Windows：包装脚本内容 + 计划任务指向它。
        s.wrapper = Some(PathBuf::from("/var/lib/nexus/nexus-service.cmd"));
        let xml = render_task_xml(&s, Some("PC\\u"));
        assert!(xml.contains("<Command>/var/lib/nexus/nexus-service.cmd</Command><Arguments></Arguments>"), "{xml}");
        let w = render_windows_wrapper(&s);
        assert!(w.contains("@echo off") && w.contains("set \"FOO=a b\""), "{w}");
        // 解析 --env：合法、重复覆盖、非法拒绝。
        let pairs = parse_env_pairs(&args(&["A=1", "B=x=y", "A=2"])).unwrap();
        assert_eq!(pairs, vec![("B".to_string(), "x=y".to_string()), ("A".to_string(), "2".to_string())]);
        assert!(parse_env_pairs(&args(&["NOEQUALS"])).is_err());
        assert!(parse_env_pairs(&args(&["1BAD=x"])).is_err());
        assert!(parse_env_pairs(&args(&["A=x\"y"])).is_err());
        // 定义文件里的键名（doctor 比较用）。
        let tmp = tempfile::tempdir().unwrap();
        let def = tmp.path().join("unit");
        std::fs::write(&def, render_systemd(&s)).unwrap();
        let keys = definition_env_keys(&def);
        assert!(keys.contains(&"FOO".to_string()) && keys.contains(&"NEXUS_SUPERVISOR".to_string()), "{keys:?}");
    }

    #[test]
    fn install_passes_env_and_records_only_keys() {
        // covers: R199
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp_env(tmp.path());
        let data = tmp.path().join("data");
        let exe = Path::new("/usr/bin/nexus");
        let pairs = parse_env_pairs(&args(&["NEXUS_LOCAL_CONTROL_TCP=1", "NEXUS_RELAY_PROXY_FROM_ENV=1"])).unwrap();
        let mut dry = DryRunner::default();
        install(&env, &mut dry, Scope::User, exe, &data, &args(&["--name", "a"]), &pairs, None, false, &mut || true).unwrap();
        let def = std::fs::read_to_string(env.definition_path(Scope::User)).unwrap();
        assert!(def.contains("Environment=\"NEXUS_LOCAL_CONTROL_TCP=1\""), "{def}");
        assert!(def.contains("Environment=\"NEXUS_RELAY_PROXY_FROM_ENV=1\""), "{def}");
        let rec = std::fs::read_to_string(data.join(RECORD_FILE)).unwrap();
        assert!(rec.contains("NEXUS_LOCAL_CONTROL_TCP") && rec.contains("env_keys"), "{rec}");
        assert!(!rec.contains("NEXUS_LOCAL_CONTROL_TCP=1"), "安装记录只存键名：{rec}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let md = std::fs::metadata(env.definition_path(Scope::User)).unwrap();
            assert_eq!(md.permissions().mode() & 0o777, 0o600);
        }
        // Windows：有 env 时生成包装脚本与 icacls 命令，卸载时清理。
        let tmp = tempfile::tempdir().unwrap();
        let win_env = Env { platform: Platform::Windows, ..tmp_env(tmp.path()) };
        let win_data = tmp.path().join("dataw");
        let mut dry = DryRunner::default();
        install(&win_env, &mut dry, Scope::User, exe, &win_data, &args(&["--name", "a"]), &pairs, None, false, &mut || true).unwrap();
        let wrapper = win_env.definition_path(Scope::User).with_file_name("nexus-service.cmd");
        let text = std::fs::read_to_string(&wrapper).unwrap();
        assert!(text.contains("set \"NEXUS_LOCAL_CONTROL_TCP=1\""), "{text}");
        assert!(dry.calls.iter().any(|c| c[0] == "icacls" && c.iter().any(|a| a == "/inheritance:r")), "{:?}", dry.calls);
        let mut dry2 = DryRunner::default();
        uninstall(&win_env, &mut dry2, Some(Scope::User), &win_data).unwrap();
        assert!(!wrapper.exists(), "卸载后包装脚本应删除");
    }
}
