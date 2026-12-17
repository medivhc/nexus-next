//! R250：常驻程序上次是怎么结束的。
//!
//! 被 `kill -9`、内存不足、断电、手机系统清理结束时，进程来不及留下任何话。所以不靠“临终遗言”，而是对账：
//! 启动时写 `run.json`（进程号、版本、启动时间、开机号），运行中每 30 秒刷新“最后存活时间”，能正常结束时
//! 补上结束原因。下次启动先读上一份 `run.json`：
//!
//! - 有结束原因：照原样报告（停止、升级、卡死看门狗、出错）；收到 SIGTERM 而开机号变了的是关机重启。
//! - 没有结束原因：诊断日志里有这次运行的崩溃记录就是崩溃；Android 外壳交来的系统退出原因与进程号对得上就用它；
//!   开机号变了是断电、强制关机或系统崩溃；开机号没变是被直接结束（SIGKILL、内存不足、任务管理器）。
//!
//! 结论写进诊断日志（`daemon.last_exit`）和 `exits.jsonl`（只留最近 [`KEEP`] 条），`nexus last-exit`、
//! `nexus doctor`、`nexus status --json` 读取它。`reason` 与 `hint` 是固定的英文枚举，给 agent 直接判断。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// 本次运行的记录。
pub const RUN_FILE: &str = "run.json";
/// 历次结束的结论，一行一条。
pub const EXITS_FILE: &str = "exits.jsonl";
/// Android 外壳在启动核心前写下的系统退出原因（`ActivityManager.getHistoricalProcessExitReasons`）。
pub const ANDROID_EXIT_FILE: &str = "process-exit.json";
/// 存活时间的刷新间隔。
pub const HEARTBEAT: Duration = Duration::from_secs(30);
/// `exits.jsonl` 留下的条数。
pub const KEEP: usize = 20;
/// 这段时间里异常结束达到 [`LOOP_COUNT`] 次算崩溃循环。
pub const LOOP_WINDOW_MS: u64 = 10 * 60 * 1000;
pub const LOOP_COUNT: usize = 3;
/// 记录格式版本：不认识的版本当作没有记录。
const VERSION: u32 = 1;

/// 结束原因。序列化成固定的英文，给 agent 判断用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// `nexus stop`、应用里断开等本人发起的停止。
    CleanStop,
    /// 收到 SIGTERM（服务管理器停止服务，或关机）。
    Terminated,
    /// 收到 Ctrl-C（SIGINT）。
    Interrupted,
    /// 升级后重新启动（M7.3）。
    Upgrade,
    /// 常驻程序出错退出。
    Error,
    /// 主循环卡死，看门狗让进程退出（#174）。
    StallWatchdog,
    /// 程序崩溃（panic）。
    Panic,
    /// 关机或重启：结束前收到了 SIGTERM，之后开机号变了。
    Reboot,
    /// 断电、强制关机或系统崩溃：没有收到任何通知，开机号变了。
    PowerLoss,
    /// 被直接结束（SIGKILL、内存不足、任务管理器）：没有收到任何通知，开机号没变。
    Killed,
    /// Android：系统因内存不足结束。
    LowMemory,
    /// Android：系统或厂商的后台清理、省电策略结束。
    SystemKilled,
    /// Android：本人在系统设置里强行停止。
    UserForceStop,
    /// Android：应用崩溃（Java 或原生）。
    Crash,
    /// Android：应用无响应被结束。
    Anr,
    /// 记录不全，判断不出。
    Unknown,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::CleanStop => "clean_stop",
            Reason::Terminated => "terminated",
            Reason::Interrupted => "interrupted",
            Reason::Upgrade => "upgrade",
            Reason::Error => "error",
            Reason::StallWatchdog => "stall_watchdog",
            Reason::Panic => "panic",
            Reason::Reboot => "reboot",
            Reason::PowerLoss => "power_loss",
            Reason::Killed => "killed",
            Reason::LowMemory => "low_memory",
            Reason::SystemKilled => "system_killed",
            Reason::UserForceStop => "user_force_stop",
            Reason::Crash => "crash",
            Reason::Anr => "anr",
            Reason::Unknown => "unknown",
        }
    }

    /// 本人或系统有序发起的结束，不算异常。
    pub fn expected(self) -> bool {
        matches!(
            self,
            Reason::CleanStop
                | Reason::Terminated
                | Reason::Interrupted
                | Reason::Upgrade
                | Reason::Reboot
                | Reason::UserForceStop
        )
    }

    /// 给人看的一句话。
    pub fn label(self) -> &'static str {
        match self {
            Reason::CleanStop => "本人停止",
            Reason::Terminated => "收到停止信号（服务管理器停止了服务）",
            Reason::Interrupted => "在终端里按了 Ctrl-C",
            Reason::Upgrade => "升级后重新启动",
            Reason::Error => "出错退出",
            Reason::StallWatchdog => "主循环卡死，看门狗让进程退出",
            Reason::Panic => "程序崩溃",
            Reason::Reboot => "设备关机或重启",
            Reason::PowerLoss => "设备断电、强制关机或系统崩溃（重启前没有通知 nexus）",
            Reason::Killed => "进程被直接结束（kill -9、内存不足或任务管理器）",
            Reason::LowMemory => "系统因内存不足结束了应用",
            Reason::SystemKilled => "系统或厂商的后台清理结束了应用",
            Reason::UserForceStop => "在系统设置里强行停止了应用",
            Reason::Crash => "应用崩溃",
            Reason::Anr => "应用无响应被系统结束",
            Reason::Unknown => "判断不出（记录不全）",
        }
    }
}

/// 建议的下一步。固定的英文，给 agent 判断用。
pub fn hint(reason: Reason, crash_loop: bool) -> &'static str {
    if crash_loop {
        return "report_bug";
    }
    match reason {
        Reason::CleanStop
        | Reason::Terminated
        | Reason::Interrupted
        | Reason::Upgrade
        | Reason::Reboot
        | Reason::UserForceStop => "none",
        Reason::PowerLoss | Reason::Unknown => "retry",
        Reason::Killed => "check_memory",
        Reason::LowMemory | Reason::SystemKilled => "wait_user:battery_whitelist",
        Reason::Error | Reason::StallWatchdog | Reason::Panic | Reason::Crash | Reason::Anr => "report_bug",
    }
}

/// 有序结束时补上的结束原因。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitMark {
    pub reason: Reason,
    pub at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 一次运行的记录（`run.json`）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    pub v: u32,
    pub pid: u32,
    pub version: String,
    pub started_ms: u64,
    #[serde(default)]
    pub boot_id: Option<String>,
    pub heartbeat_ms: u64,
    #[serde(default)]
    pub exit: Option<ExitMark>,
}

/// Android 外壳交来的系统退出记录（只取与上次运行进程号相同的一条）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AndroidExit {
    pub pid: u32,
    /// `ApplicationExitInfo` 的原因，外壳转成小写名字：`low_memory`、`signaled`、`user_requested`……
    pub reason: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub timestamp_ms: u64,
    #[serde(default)]
    pub status: i32,
}

impl AndroidExit {
    fn reason(&self) -> Reason {
        match self.reason.as_str() {
            "low_memory" => Reason::LowMemory,
            "user_requested" | "user_stopped" => Reason::UserForceStop,
            "crash" | "crash_native" | "initialization_failure" => Reason::Crash,
            "anr" => Reason::Anr,
            "package_updated" => Reason::Upgrade,
            "signaled" | "excessive_resource_usage" | "freezer" | "other" | "dependency_died" | "permission_change"
            | "package_state_change" => Reason::SystemKilled,
            "exit_self" => Reason::Error,
            _ => Reason::Unknown,
        }
    }
}

/// 结论：上次是怎么结束的。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LastExit {
    pub reason: Reason,
    /// 结束时间：有记录的用记录；没有的取最后存活时间（实际结束在这之后 30 秒内）。
    pub at_ms: u64,
    /// `recorded`：进程自己记下的；`system`：系统给出的；`inferred`：由开机号和存活时间推断。
    pub confidence: String,
    pub started_ms: u64,
    /// 上次运行了多久（到结束时间为止）。
    pub uptime_ms: u64,
    pub version: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub hint: String,
    /// 这次启动时判断的时间。
    pub detected_ms: u64,
    /// 最近 10 分钟里（含这次）异常结束的次数。
    #[serde(default)]
    pub recent_abnormal: usize,
    #[serde(default)]
    pub crash_loop: bool,
    /// 重启后自动恢复的东西，如 `terminal:<名字>`。
    #[serde(default)]
    pub restored: Vec<String>,
    /// 没能恢复的东西，如 `terminal:<名字>:programs`（会话恢复了，里面运行的程序没有）。
    #[serde(default)]
    pub not_restored: Vec<String>,
}

impl LastExit {
    pub fn to_json(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        v["label"] = json!(self.reason.label());
        v["expected"] = json!(self.reason.expected());
        v
    }

    /// 给人看的几行。
    pub fn human(&self) -> String {
        let mut out = format!(
            "上次结束：{}（{}）\n  时间：{}{}\n  上次运行了 {}，版本 {}，进程 {}\n",
            self.reason.label(),
            self.reason.as_str(),
            local_time(self.at_ms),
            if self.confidence == "inferred" { "前后（最后存活时间，实际在这之后 30 秒内）" } else { "" },
            duration_text(self.uptime_ms),
            self.version,
            self.pid,
        );
        if let Some(d) = &self.detail {
            out.push_str(&format!("  详情：{d}\n"));
        }
        if self.crash_loop {
            out.push_str(&format!(
                "  注意：最近 10 分钟异常结束了 {} 次（崩溃循环），请用 nexus doctor --bundle 导出证据报告问题\n",
                self.recent_abnormal
            ));
        }
        if !self.restored.is_empty() {
            out.push_str(&format!("  已恢复：{}\n", self.restored.join("、")));
        }
        if !self.not_restored.is_empty() {
            out.push_str(&format!("  没能恢复：{}\n", self.not_restored.join("、")));
        }
        out
    }
}

fn duration_text(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s} 秒"),
        60..=3599 => format!("{} 分钟", s / 60),
        3600..=86_399 => format!("{} 小时 {} 分钟", s / 3600, s % 3600 / 60),
        _ => format!("{} 天 {} 小时", s / 86_400, s % 86_400 / 3600),
    }
}

fn local_time(ms: u64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_millis_opt(ms as i64) {
        chrono::LocalResult::Single(t) => t.format("%Y-%m-%d %H:%M:%S").to_string(),
        _ => nexus_fabric::diag::utc_time(ms),
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// 本次开机的标识。Linux/Android 用内核的 boot_id；macOS 与 Windows 用开机时间（`t:<秒>`，比较时容许误差）。
pub fn boot_id() -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        // `{ sec = 1700000000, usec = 0 } Tue Nov 14 ...`
        let out = std::process::Command::new("sysctl").args(["-n", "kern.boottime"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let sec = text.split("sec =").nth(1)?.split(',').next()?.trim().parse::<u64>().ok()?;
        Some(format!("t:{sec}"))
    }
    #[cfg(windows)]
    {
        // 保持 #![forbid(unsafe_code)]，与 macOS 一致在启动时调用一次系统命令获取开机毫秒数。
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "[Environment]::TickCount64"])
            .output()
            .ok()?;
        let up = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()?;
        Some(format!("t:{}", now_ms().saturating_sub(up) / 1000))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", windows)))]
    {
        None
    }
}

/// 两个开机号是不是同一次开机。按开机时间给出的容许 2 分钟误差（休眠时计数器的漂移）。
pub fn same_boot(a: &str, b: &str) -> bool {
    match (a.strip_prefix("t:").and_then(|s| s.parse::<i64>().ok()), b.strip_prefix("t:").and_then(|s| s.parse::<i64>().ok())) {
        (Some(x), Some(y)) => (x - y).abs() <= 120,
        _ => a == b,
    }
}

/// 由上一份运行记录推断它是怎么结束的。纯函数，便于测试。
/// `panic` 是诊断日志里这次运行期间最后一条崩溃记录（位置与消息）。
pub fn classify(
    prev: &RunRecord,
    boot_now: Option<&str>,
    panic: Option<&str>,
    android: Option<&AndroidExit>,
    now: u64,
) -> LastExit {
    let rebooted = match (prev.boot_id.as_deref(), boot_now) {
        (Some(a), Some(b)) => Some(!same_boot(a, b)),
        _ => None,
    };
    let (reason, at_ms, confidence, detail) = if let Some(mark) = &prev.exit {
        let reason = if mark.reason == Reason::Terminated && rebooted == Some(true) { Reason::Reboot } else { mark.reason };
        (reason, mark.at_ms, "recorded", mark.detail.clone())
    } else if let Some(p) = panic {
        (Reason::Panic, prev.heartbeat_ms, "recorded", Some(p.to_string()))
    } else if let Some(a) = android.filter(|a| a.pid == prev.pid) {
        let at = if a.timestamp_ms >= prev.started_ms { a.timestamp_ms } else { prev.heartbeat_ms };
        let detail = match a.description.as_deref().filter(|d| !d.is_empty()) {
            Some(d) => format!("系统记录：{}（{d}）", a.reason),
            None => format!("系统记录：{}", a.reason),
        };
        (a.reason(), at, "system", Some(detail))
    } else {
        match rebooted {
            Some(true) => (Reason::PowerLoss, prev.heartbeat_ms, "inferred", None),
            Some(false) => (Reason::Killed, prev.heartbeat_ms, "inferred", None),
            None => (Reason::Unknown, prev.heartbeat_ms, "inferred", Some("这台设备取不到开机号".into())),
        }
    };
    LastExit {
        reason,
        at_ms,
        confidence: confidence.into(),
        started_ms: prev.started_ms,
        uptime_ms: at_ms.saturating_sub(prev.started_ms),
        version: prev.version.clone(),
        pid: prev.pid,
        detail,
        hint: hint(reason, false).into(),
        detected_ms: now,
        recent_abnormal: 0,
        crash_loop: false,
        restored: Vec::new(),
        not_restored: Vec::new(),
    }
}

/// 用历史记录（旧的在前，不含 `current`）补上崩溃循环的判断。
pub fn apply_loop(current: &mut LastExit, history: &[LastExit]) {
    let since = current.detected_ms.saturating_sub(LOOP_WINDOW_MS);
    let abnormal = |e: &LastExit| !e.reason.expected() && e.detected_ms >= since;
    current.recent_abnormal =
        history.iter().filter(|e| abnormal(e)).count() + usize::from(!current.reason.expected());
    current.crash_loop = !current.reason.expected() && current.recent_abnormal >= LOOP_COUNT;
    current.hint = hint(current.reason, current.crash_loop).into();
}

/// 终端会话的去留：持有进程还活着的原样接管（`intact`），只剩状态文件的会重新启动 shell（`restored`）。
pub fn session_inventory(data_dir: &Path) -> (Vec<String>, Vec<String>) {
    let dir = nexus_sys_real::holder::sessions_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else { return (Vec::new(), Vec::new()) };
    let mut intact = Vec::new();
    let mut restored = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".state")) else {
            continue;
        };
        if holder_alive(&dir, name) {
            intact.push(name.to_string());
        } else {
            restored.push(name.to_string());
        }
    }
    intact.sort();
    restored.sort();
    (intact, restored)
}

fn holder_alive(dir: &Path, name: &str) -> bool {
    let pid = std::fs::read_to_string(dir.join(format!("{name}.pid"))).ok().and_then(|s| s.trim().parse::<u32>().ok());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // 进程号还在、不是僵尸（父进程被结束后可能还没人收尸），而且确实是持有进程（防进程号复用）。
        pid.is_some_and(|p| {
            let zombie = std::fs::read_to_string(format!("/proc/{p}/stat"))
                .ok()
                .and_then(|s| s.rsplit_once(')').map(|(_, rest)| rest.trim_start().starts_with('Z')))
                .unwrap_or(true);
            let holder = std::fs::read(format!("/proc/{p}/cmdline"))
                .is_ok_and(|c| String::from_utf8_lossy(&c).contains("session-hold"));
            !zombie && holder
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        pid.is_some() && dir.join(format!("{name}.sock")).exists()
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// 先写临时文件再改名：进程在写的中途被结束也不会留下半个文件。
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// 历次结论（旧的在前）。
pub fn history(data_dir: &Path) -> Vec<LastExit> {
    std::fs::read_to_string(data_dir.join(EXITS_FILE))
        .map(|t| t.lines().filter_map(|l| serde_json::from_str(l.trim()).ok()).collect())
        .unwrap_or_default()
}

/// 最近一次结论。
pub fn latest(data_dir: &Path) -> Option<LastExit> {
    history(data_dir).pop()
}

fn save_history(data_dir: &Path, mut list: Vec<LastExit>) {
    if list.len() > KEEP {
        list.drain(..list.len() - KEEP);
    }
    let text: String = list.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
    let _ = write_atomic(&data_dir.join(EXITS_FILE), text.as_bytes());
}

/// 诊断日志里 `since` 之后最后一条崩溃记录。
fn panic_since(data_dir: &Path, since: u64) -> Option<String> {
    let events = nexus_fabric::diag::read(&data_dir.join(nexus_fabric::diag::FILE_NAME), 2000);
    events.iter().rev().find(|e| e.kind == "panic" && e.t >= since).map(|e| {
        let msg = e.str("message").unwrap_or_default();
        let loc = e.str("location").unwrap_or_default();
        format!("{msg} @ {loc}").trim().to_string()
    })
}

static CURRENT: Mutex<Option<(PathBuf, RunRecord)>> = Mutex::new(None);

/// 常驻程序启动时调用：判断上次怎么结束、记下结论、开始这次的运行记录。返回结论（首次运行时没有）。
pub fn begin(data_dir: &Path) -> Option<LastExit> {
    let now = now_ms();
    let run_path = data_dir.join(RUN_FILE);
    let boot = boot_id();
    let prev: Option<RunRecord> = read_json::<RunRecord>(&run_path).filter(|r| r.v == VERSION);
    let android: Option<AndroidExit> = read_json(&data_dir.join(ANDROID_EXIT_FILE));
    let _ = std::fs::remove_file(data_dir.join(ANDROID_EXIT_FILE));
    let result = prev.map(|prev| {
        let panic = if prev.exit.is_none() { panic_since(data_dir, prev.started_ms) } else { None };
        let mut last = classify(&prev, boot.as_deref(), panic.as_deref(), android.as_ref(), now);
        let (intact, restored) = session_inventory(data_dir);
        last.restored = intact.iter().chain(&restored).map(|n| format!("terminal:{n}")).collect();
        last.not_restored = restored.iter().map(|n| format!("terminal:{n}:programs")).collect();
        let mut hist = history(data_dir);
        apply_loop(&mut last, &hist);
        hist.push(last.clone());
        save_history(data_dir, hist);
        nexus_fabric::diag::emit("daemon.last_exit", diag_fields(&last));
        last
    });
    let record = RunRecord {
        v: VERSION,
        pid: std::process::id(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        started_ms: now,
        boot_id: boot,
        heartbeat_ms: now,
        exit: None,
    };
    if let Ok(bytes) = serde_json::to_vec(&record) {
        let _ = write_atomic(&run_path, &bytes);
    }
    if let Ok(mut cur) = CURRENT.lock() {
        *cur = Some((run_path, record));
    }
    result
}

fn diag_fields(e: &LastExit) -> Value {
    json!({
        "reason": e.reason.as_str(),
        "at": e.at_ms,
        "confidence": e.confidence,
        "uptime_ms": e.uptime_ms,
        "version": e.version,
        "detail": e.detail,
        "hint": e.hint,
        "crash_loop": e.crash_loop,
        "recent_abnormal": e.recent_abnormal,
        "restored": e.restored,
        "not_restored": e.not_restored,
    })
}

fn update(f: impl FnOnce(&mut RunRecord)) {
    let Ok(mut cur) = CURRENT.lock() else { return };
    let Some((path, record)) = cur.as_mut() else { return };
    f(record);
    if let Ok(bytes) = serde_json::to_vec(record) {
        let _ = write_atomic(path, &bytes);
    }
}

/// 刷新最后存活时间。
pub fn heartbeat() {
    update(|r| {
        if r.exit.is_none() {
            r.heartbeat_ms = now_ms();
        }
    });
}

/// 记下这次运行的结束原因。只记第一次（例如看门狗先记了，之后的出错不覆盖）。
pub fn mark(reason: Reason, detail: Option<String>) {
    update(|r| {
        if r.exit.is_none() {
            let now = now_ms();
            r.heartbeat_ms = now;
            r.exit = Some(ExitMark { reason, at_ms: now, detail });
        }
    });
}

/// 后台刷新存活时间。用单独的线程，不依赖主循环（主循环卡住由看门狗记录）。
pub fn start_heartbeat() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("nexus-run-heartbeat".into()).spawn(|| loop {
            std::thread::sleep(HEARTBEAT);
            heartbeat();
        });
    });
}

/// 收到的停止信号（`daemon::signalled` 记下，结束时据此写原因）。
pub mod stop_signal {
    use std::sync::atomic::{AtomicU8, Ordering};
    static SIGNAL: AtomicU8 = AtomicU8::new(0);
    pub fn set_terminate() {
        SIGNAL.store(1, Ordering::SeqCst);
    }
    pub fn set_interrupt() {
        SIGNAL.store(2, Ordering::SeqCst);
    }
    pub fn reason() -> Option<super::Reason> {
        match SIGNAL.load(Ordering::SeqCst) {
            1 => Some(super::Reason::Terminated),
            2 => Some(super::Reason::Interrupted),
            _ => None,
        }
    }
}

/// 证据包（`nexus doctor --bundle`）：历次结论，以及每次结束前 5 分钟到之后 1 分钟的诊断日志。
pub fn bundle(data_dir: &Path) -> Value {
    let hist = history(data_dir);
    let events = nexus_fabric::diag::read(&data_dir.join(nexus_fabric::diag::FILE_NAME), 20_000);
    let exits: Vec<Value> = hist
        .iter()
        .map(|e| {
            let (from, to) = (e.at_ms.saturating_sub(5 * 60 * 1000), e.at_ms + 60 * 1000);
            let around: Vec<&nexus_fabric::diag::Event> = events.iter().filter(|ev| ev.t >= from && ev.t <= to).collect();
            let mut v = e.to_json();
            v["diag"] = serde_json::to_value(around).unwrap_or(Value::Null);
            v
        })
        .collect();
    json!({
        "schema": "nexus.exit-bundle/1",
        "created_ms": now_ms(),
        "cli_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "current_run": read_json::<RunRecord>(&data_dir.join(RUN_FILE)),
        "exits": exits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(boot: &str, exit: Option<ExitMark>) -> RunRecord {
        RunRecord {
            v: 1,
            pid: 42,
            version: "0.6.9".into(),
            started_ms: 1_000_000,
            boot_id: Some(boot.into()),
            heartbeat_ms: 4_600_000,
            exit,
        }
    }

    fn mark_at(reason: Reason) -> Option<ExitMark> {
        Some(ExitMark { reason, at_ms: 4_610_000, detail: None })
    }

    // covers: R250
    #[test]
    fn recorded_reasons_are_reported_as_recorded() {
        for r in [Reason::CleanStop, Reason::Upgrade, Reason::StallWatchdog, Reason::Error, Reason::Interrupted] {
            let e = classify(&rec("A", mark_at(r)), Some("A"), None, None, 5_000_000);
            assert_eq!((e.reason, e.confidence.as_str(), e.at_ms), (r, "recorded", 4_610_000));
            assert_eq!(e.uptime_ms, 3_610_000);
        }
    }

    // covers: R250
    #[test]
    fn sigterm_then_new_boot_is_reboot_same_boot_is_terminated() {
        assert_eq!(classify(&rec("A", mark_at(Reason::Terminated)), Some("B"), None, None, 9).reason, Reason::Reboot);
        assert_eq!(classify(&rec("A", mark_at(Reason::Terminated)), Some("A"), None, None, 9).reason, Reason::Terminated);
    }

    // covers: R250
    #[test]
    fn no_mark_infers_power_loss_or_kill_from_boot_id() {
        let p = classify(&rec("A", None), Some("B"), None, None, 9);
        assert_eq!((p.reason, p.confidence.as_str(), p.at_ms, p.hint.as_str()), (Reason::PowerLoss, "inferred", 4_600_000, "retry"));
        let k = classify(&rec("A", None), Some("A"), None, None, 9);
        assert_eq!((k.reason, k.hint.as_str()), (Reason::Killed, "check_memory"));
        let mut no_boot = rec("A", None);
        no_boot.boot_id = None;
        assert_eq!(classify(&no_boot, Some("A"), None, None, 9).reason, Reason::Unknown);
    }

    // covers: R250
    #[test]
    fn boot_time_ids_tolerate_drift() {
        assert!(same_boot("t:1000", "t:1100"));
        assert!(!same_boot("t:1000", "t:1200"));
        assert!(!same_boot("abc", "abd"));
    }

    // covers: R250
    #[test]
    fn panic_in_diag_beats_inference() {
        let e = classify(&rec("A", None), Some("B"), Some("boom @ a.rs:1"), None, 9);
        assert_eq!((e.reason, e.detail.as_deref(), e.hint.as_str()), (Reason::Panic, Some("boom @ a.rs:1"), "report_bug"));
    }

    // covers: R250
    #[test]
    fn android_exit_info_used_only_when_pid_matches() {
        let a = AndroidExit {
            pid: 42,
            reason: "low_memory".into(),
            description: Some("lmk".into()),
            timestamp_ms: 4_620_000,
            status: 0,
        };
        let e = classify(&rec("A", None), Some("A"), None, Some(&a), 9);
        assert_eq!((e.reason, e.confidence.as_str(), e.at_ms), (Reason::LowMemory, "system", 4_620_000));
        assert_eq!(e.hint, "wait_user:battery_whitelist");
        let other = AndroidExit { pid: 7, ..a.clone() };
        assert_eq!(classify(&rec("A", None), Some("A"), None, Some(&other), 9).reason, Reason::Killed);
        for (raw, want) in [
            ("user_requested", Reason::UserForceStop),
            ("signaled", Reason::SystemKilled),
            ("crash_native", Reason::Crash),
            ("anr", Reason::Anr),
            ("package_updated", Reason::Upgrade),
        ] {
            let x = AndroidExit { reason: raw.into(), ..a.clone() };
            assert_eq!(classify(&rec("A", None), Some("A"), None, Some(&x), 9).reason, want, "{raw}");
        }
    }

    // covers: R250
    #[test]
    fn three_abnormal_exits_in_ten_minutes_is_a_crash_loop() {
        let now = 100 * 60 * 1000;
        let at = |reason, ago_min: u64| {
            let mut e = classify(&rec("A", None), Some("A"), None, None, now - ago_min * 60 * 1000);
            e.reason = reason;
            e
        };
        let hist = vec![at(Reason::Killed, 30), at(Reason::Panic, 8), at(Reason::CleanStop, 5), at(Reason::Killed, 2)];
        let mut cur = at(Reason::StallWatchdog, 0);
        apply_loop(&mut cur, &hist);
        assert_eq!((cur.recent_abnormal, cur.crash_loop, cur.hint.as_str()), (3, true, "report_bug"));
        let mut clean = at(Reason::CleanStop, 0);
        apply_loop(&mut clean, &hist);
        assert!(!clean.crash_loop);
        assert_eq!(clean.hint, "none");
    }

    // covers: R250
    #[test]
    fn begin_mark_and_next_begin_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        assert!(begin(dir.path()).is_none(), "首次运行没有上次");
        mark(Reason::StallWatchdog, Some("silent 180s".into()));
        mark(Reason::Error, None); // 只记第一次
        let last = begin(dir.path()).expect("第二次启动有结论");
        assert_eq!((last.reason, last.detail.as_deref()), (Reason::StallWatchdog, Some("silent 180s")));
        // 这次没有记下原因就“消失”：下次推断为被直接结束（同一次开机）。
        let last = begin(dir.path()).expect("第三次");
        if boot_id().is_some() {
            assert_eq!(last.reason, Reason::Killed);
        }
        assert_eq!(history(dir.path()).len(), 2);
        assert_eq!(latest(dir.path()).unwrap().reason, last.reason);
        let b = bundle(dir.path());
        assert_eq!(b["exits"].as_array().unwrap().len(), 2);
        assert_eq!(b["exits"][0]["reason"], "stall_watchdog");
    }

    // covers: R250
    #[test]
    fn json_has_stable_agent_fields() {
        let e = classify(&rec("A", None), Some("B"), None, None, 9);
        let v = e.to_json();
        for k in ["reason", "at_ms", "confidence", "uptime_ms", "hint", "crash_loop", "restored", "not_restored", "label", "expected"] {
            assert!(v.get(k).is_some(), "缺少 {k}: {v}");
        }
        assert_eq!(v["reason"], "power_loss");
        assert_eq!(v["expected"], false);
    }
}
