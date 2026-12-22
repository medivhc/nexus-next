//! 本地代理引擎托管（R142）：独立精简子进程（默认 `clash-rs`）的订阅拉取、安全清洗、生命周期监督与本机 Clash REST API 代理。
//!
//! 安全边界：
//! - 订阅 YAML 必须先通过 [`nexus_net_core::proxy_engine::sanitize_clash_subscription`] 强制清洗；
//! - 代理引擎仅绑定 `127.0.0.1` 的随机 `socks-port` 与随机 `external-controller` + 随机 `secret`；
//! - 控制器 `secret` 仅存本地 0600 文件，绝不写入状态 JSON、日志或返回前端；
//! - 启用引擎时默认公网出站锁定到该本机 SOCKS5 端口，启动/重启/崩溃期间保持 fail-closed，绝不静默降级直连。

use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nexus_net_core::proxy_engine::{
    redact_subscription_url, sanitize_clash_subscription, SanitizeOptions, MAX_SUBSCRIPTION_BYTES,
};
use nexus_net_core::route::Outbound;
use nexus_runtime::{CtlCall, CtlServer};
use nexus_wire::{CtlRequest, CtlResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Notify};
use url::{Position, Url};

const ENGINE_DIR: &str = "proxy-engine";
const CONFIG_FILE: &str = "config.json";
const RAW_SUB_FILE: &str = "subscription.raw.yaml";
const RUNTIME_YAML_FILE: &str = "runtime.yaml";
const RUNTIME_STATE_FILE: &str = "runtime.json";
const SECRET_FILE: &str = "controller.secret";
const LOG_FILE: &str = "engine.log";

const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const API_TIMEOUT: Duration = Duration::from_secs(16);
const MAX_REDIRECTS: usize = 5;
const DEFAULT_SUBSCRIPTION_UA: &str = "ClashMeta/1.18 Nexus/0.3";
const DEFAULT_DELAY_URL: &str = "http://www.gstatic.com/generate_204";
const DEFAULT_DELAY_TIMEOUT_MS: u32 = 5_000;
const MAX_DELAY_TIMEOUT_MS: u32 = 15_000;

/// 持久化在 `<data_dir>/proxy-engine/config.json` 的配置。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EngineConfig {
    pub enabled: bool,
    pub generation: u64,
    #[serde(default)]
    pub subscription_url: Option<String>,
    #[serde(default)]
    pub subscription_user_agent: Option<String>,
    #[serde(default)]
    pub subscription_name: Option<String>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub updated_at_ms: Option<u64>,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default)]
    pub stripped_keys: Vec<String>,
    #[serde(default)]
    pub has_proxies: bool,
    #[serde(default)]
    pub proxy_count: usize,
    #[serde(default)]
    pub has_proxy_providers: bool,
    #[serde(default)]
    pub has_proxy_groups: bool,
    #[serde(default)]
    pub has_rules: bool,
    /// 清洗后实际生效的引擎模式；旧配置没有此字段时为 None（未知，需重新导入才知道）。
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rule_count: usize,
}

/// 持久化在 `<data_dir>/proxy-engine/runtime.json` 的运行态快照（不含 secret）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EngineRuntimeState {
    pub state: String,
    pub pid: Option<u32>,
    pub socks_addr: Option<String>,
    pub controller_addr: Option<String>,
    pub started_at_ms: Option<u64>,
    pub restart_count: u32,
    pub generation: u64,
    pub last_error: Option<String>,
    pub binary_found: bool,
    pub binary_path: Option<String>,
}

/// 对外（CLI / UI）返回的脱敏状态视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngineStatusView {
    pub enabled: bool,
    pub state: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub socks_addr: Option<String>,
    pub has_subscription: bool,
    pub has_subscription_url: bool,
    #[serde(default)]
    pub has_custom_subscription_user_agent: bool,
    pub subscription_name: Option<String>,
    pub subscription_url_redacted: Option<String>,
    pub updated_at_ms: Option<u64>,
    pub started_at_ms: Option<u64>,
    pub restart_count: u32,
    pub binary_found: bool,
    pub binary_path: Option<String>,
    pub stripped_keys: Vec<String>,
    pub last_error: Option<String>,
    pub fail_closed: bool,
    /// 订阅是否带 rules 段、清洗后实际模式与规则条数。
    /// mode 不是 rule 时 rules 不会被引擎执行，状态面必须可见。
    #[serde(default)]
    pub has_rules: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rule_count: usize,
}

/// 导入订阅返回摘要。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportSummary {
    pub subscription_name: Option<String>,
    pub subscription_url_redacted: Option<String>,
    pub stripped_keys: Vec<String>,
    pub has_proxies: bool,
    pub proxy_count: usize,
    pub has_proxy_providers: bool,
    pub has_proxy_groups: bool,
    pub has_rules: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rule_count: usize,
    pub updated_at_ms: u64,
    pub status: EngineStatusView,
}

/// 策略组中的一个可选节点。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyMemberView {
    pub name: String,
    pub kind: Option<String>,
    pub delay_ms: Option<u32>,
    pub alive: Option<bool>,
}

/// 策略组视图。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyGroupView {
    pub name: String,
    pub kind: String,
    pub now: Option<String>,
    pub selectable: bool,
    pub members: Vec<ProxyMemberView>,
}

static NOTIFIERS: OnceLock<Mutex<HashMap<PathBuf, Arc<Notify>>>> = OnceLock::new();

fn notifier_for(data_dir: &Path) -> Arc<Notify> {
    let map = NOTIFIERS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(data_dir.to_path_buf())
        .or_insert_with(|| Arc::new(Notify::new()))
        .clone()
}

/// 唤醒同进程内的代理引擎 supervisor。
///
/// 注意（A-3）：此通知基于进程内 `Arc<Notify>`，仅对同进程 supervisor 有效；
/// 跨进程调用（例如独立 CLI 命令修改配置）依赖 `run_supervisor` 中的 300ms 轮询兜底。
pub fn notify_dir(data_dir: &Path) {
    notifier_for(data_dir).notify_one();
}

fn engine_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(ENGINE_DIR)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 快速读取本机是否已启用本地代理引擎（Android `NexusVpnService` 用此决定是否开启全量接管）。
pub fn engine_enabled(data_dir: &Path) -> bool {
    load_config(data_dir).is_some_and(|cfg| cfg.enabled)
}

pub fn load_config(data_dir: &Path) -> Option<EngineConfig> {
    let bytes = std::fs::read(engine_dir(data_dir).join(CONFIG_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_config(data_dir: &Path, cfg: &EngineConfig) -> Result<(), String> {
    let dir = engine_dir(data_dir);
    create_private_dir(&dir)?;
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| format!("编码代理引擎配置失败：{e}"))?;
    atomic_write_private(&dir.join(CONFIG_FILE), &bytes)
}

pub fn load_runtime_state(data_dir: &Path) -> EngineRuntimeState {
    let path = engine_dir(data_dir).join(RUNTIME_STATE_FILE);
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<EngineRuntimeState>(&b).ok())
        .unwrap_or_else(|| EngineRuntimeState {
            state: "stopped".into(),
            ..Default::default()
        })
}

fn save_runtime_state(data_dir: &Path, state: &EngineRuntimeState) {
    let dir = engine_dir(data_dir);
    if create_private_dir(&dir).is_err() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = atomic_write_private(&dir.join(RUNTIME_STATE_FILE), &bytes);
    }
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// 原子写临时文件路径：带 pid（及进程内序号）避免多进程/多线程并发写同一目标时
/// 共用一个 tmp 互相交错覆盖；rename 仍是同目录原子替换，各调用方目标文件名不变。
fn atomic_tmp_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!("tmp.{}.{seq}", std::process::id()))
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = atomic_tmp_path(path);
    std::fs::write(&tmp, bytes).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("写入 {} 失败：{e}", path.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("保存 {} 失败：{e}", path.display())
    })
}

static NATIVE_LIB_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

/// 记录 Android `nativeLibraryDir`，避免在多线程进程中调用不安全的环境变量写操作。
pub fn set_native_lib_dir(path: PathBuf) {
    if path.as_os_str().is_empty() {
        return;
    }
    let slot = NATIVE_LIB_DIR.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(path);
    }
}

fn registered_native_lib_dir() -> Option<PathBuf> {
    NATIVE_LIB_DIR
        .get()
        .and_then(|slot| slot.lock().ok())
        .and_then(|guard| guard.clone())
}

/// 按固定优先级查找可用的本地代理引擎二进制（默认 `clash-rs` / Android `libclashrs.so`）。
pub fn discover_binary(data_dir: &Path, configured: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if is_usable_file(&path) {
            return Some(path);
        }
    }
    if let Ok(env_bin) = std::env::var("NEXUS_PROXY_ENGINE_BIN") {
        let path = PathBuf::from(env_bin.trim());
        if is_usable_file(&path) {
            return Some(path);
        }
    }
    if let Some(native_dir) = registered_native_lib_dir()
        .or_else(|| std::env::var("NEXUS_ANDROID_NATIVE_LIB_DIR").ok().map(|s| PathBuf::from(s.trim())))
    {
        for name in ["libclashrs.so", "libclash_rs.so"] {
            let path = native_dir.join(name);
            if is_usable_file(&path) {
                return Some(path);
            }
        }
    }
    for name in bin_names() {
        let in_data = engine_dir(data_dir).join(name);
        if is_usable_file(&in_data) {
            return Some(in_data);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            for name in bin_names() {
                let sibling = parent.join(name);
                if is_usable_file(&sibling) {
                    return Some(sibling);
                }
            }
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in bin_names() {
                let candidate = dir.join(name);
                if is_usable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn bin_names() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &["clash-rs.exe", "clash.exe"]
    }
    #[cfg(not(windows))]
    {
        &["clash-rs", "libclashrs.so"]
    }
}

fn is_usable_file(path: &Path) -> bool {
    path.is_file()
}

/// 检查指定 PID 是否仍存活（用于 `status()` 读时兜底，防止 SIGKILL / force-stop 留下僵尸 running）。
///
/// 注意（A-1）：`kill -9` / `am force-stop` 无法触发 supervisor 优雅退出钩子，
/// 因此读时校验 PID 存活是唯一可靠的防线，切勿将其移除。
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        if !proc_dir.exists() {
            return false;
        }
        // 排除已退出但尚未被回收的僵尸进程（state == 'Z'）。
        if let Ok(stat) = std::fs::read_to_string(proc_dir.join("stat")) {
            if let Some(after_comm) = stat.rfind(')') {
                if let Some(state_char) = stat[after_comm + 1..].trim_start().chars().next() {
                    if state_char == 'Z' || state_char == 'X' {
                        return false;
                    }
                }
            }
        }
        true
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(true)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// 将 `clash-rs` 启动失败的日志尾部翻译为可读中文原因与下一步操作（F-02 / US-07）。
pub(crate) fn diagnose_engine_exit(exit_summary: &str, log_tail: &str) -> String {
    let lines: Vec<&str> = log_tail
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let joined_lower = lines.join("\n").to_ascii_lowercase();

    // 1. 缺字段（例如 `missing field \`skip-cert-verify\``）
    if let Some(pos) = joined_lower.find("missing field") {
        let joined = lines.join("\n");
        let after = &joined[pos..];
        let field = after
            .split('`')
            .nth(1)
            .or_else(|| after.split('\'').nth(1))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(name) = field {
            return format!(
                "订阅节点缺少必填字段 `{name}`，代理引擎无法解析。下一步：在订阅中补全 `{name}` 或更换标准 Clash/Mihomo 订阅后重新导入，也可停用引擎回落直连。"
            );
        }
        return "订阅节点缺少必填字段，代理引擎无法解析。下一步：检查订阅节点字段或更换标准 Clash/Mihomo 订阅后重新导入，也可停用引擎回落直连。".into();
    }

    // 2. YAML / 配置反序列化错误
    if joined_lower.contains("unknown variant")
        || joined_lower.contains("invalid type")
        || joined_lower.contains("yaml")
        || joined_lower.contains("parse config")
        || joined_lower.contains("failed to parse")
    {
        let hint = pick_error_line(&lines);
        return format!(
            "订阅配置格式不被当前代理引擎支持（{hint}）。下一步：检查订阅 YAML 语法或更换标准 Clash/Mihomo 订阅后重新导入。"
        );
    }

    // 3. 端口冲突
    if joined_lower.contains("address already in use") || joined_lower.contains("bind") {
        return "本地代理引擎监听端口被占用。下一步：重启 VPN 或稍后重试以重新分配回环端口。".into();
    }

    // 4. 权限或二进制缺失
    if joined_lower.contains("permission denied") || joined_lower.contains("no such file") {
        return "本地代理引擎可执行文件缺失或无执行权限。下一步：重新安装应用或检查二进制路径配置。".into();
    }

    // 5. 兜底：提取最后一条关键错误行，给出可执行下一步（不暴露裸“请检查 engine.log”）
    let detail = pick_error_line(&lines);
    if detail.is_empty() {
        format!(
            "本地代理引擎启动后异常退出（{exit_summary}）。下一步：重新导入有效 Clash 订阅后重试，或停用引擎回落直连。"
        )
    } else {
        format!(
            "本地代理引擎启动失败（{detail}）。下一步：检查订阅配置后重新导入，或停用引擎回落直连。"
        )
    }
}

fn pick_error_line(lines: &[&str]) -> String {
    let chosen = lines
        .iter()
        .rev()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("error") || low.contains("fail") || low.contains("panic") || low.contains("invalid")
        })
        .or_else(|| lines.last())
        .copied()
        .unwrap_or("");
    let sanitized = if chosen.to_ascii_lowercase().contains("secret")
        || chosen.to_ascii_lowercase().contains("bearer")
    {
        "认证或配置参数异常"
    } else {
        chosen
    };
    let mut out: String = sanitized.chars().take(120).collect();
    if sanitized.chars().count() > 120 {
        out.push('…');
    }
    out
}

fn read_engine_log_tail(data_dir: &Path, max_lines: usize) -> String {
    let path = engine_dir(data_dir).join(LOG_FILE);
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// 返回本机代理引擎的脱敏状态视图。
pub fn status(data_dir: &Path) -> EngineStatusView {
    let mut cfg = load_config(data_dir).unwrap_or_default();
    // 旧版本导入的订阅 config.json 没有 mode/rule_count：从已落盘的原始订阅回填，
    // 升级后立即可诊断，不要求用户重新导入（粘贴导入未必能重导）。
    if cfg.mode.is_none() {
        if let Ok(raw) = std::fs::read_to_string(engine_dir(data_dir).join(RAW_SUB_FILE)) {
            let dry_opts = SanitizeOptions {
                socks_port: 17891,
                controller_port: 19091,
                controller_secret: "dry-run-secret-0000".into(),
                allow_ipv6: false,
            };
            if let Ok(report) = sanitize_clash_subscription(&raw, &dry_opts) {
                cfg.has_rules = report.has_rules;
                cfg.mode = Some(report.mode);
                cfg.rule_count = report.rule_count;
            }
        }
    }
    let mut rt = load_runtime_state(data_dir);
    let binary = discover_binary(data_dir, cfg.binary_path.as_deref());
    let has_subscription = engine_dir(data_dir).join(RAW_SUB_FILE).is_file();

    // A-1：读时校验 PID 存活，避免进程被 SIGKILL / force-stop 后 runtime.json 长期停留在 running。
    if rt.state == "running" {
        let alive = rt.pid.is_some_and(is_pid_alive);
        if !alive {
            rt.state = "stopped".into();
            rt.pid = None;
            rt.socks_addr = None;
            rt.controller_addr = None;
            rt.started_at_ms = None;
            save_runtime_state(data_dir, &rt);
        }
    }
    let running = rt.state == "running" && rt.socks_addr.is_some() && rt.pid.is_some();
    EngineStatusView {
        enabled: cfg.enabled,
        state: if rt.state.is_empty() { "stopped".into() } else { rt.state },
        running,
        pid: rt.pid,
        socks_addr: rt.socks_addr,
        has_subscription,
        has_subscription_url: cfg.subscription_url.as_deref().is_some_and(|s| !s.is_empty()),
        has_custom_subscription_user_agent: cfg.subscription_user_agent.is_some(),
        subscription_name: cfg.subscription_name,
        subscription_url_redacted: cfg.subscription_url.as_deref().map(redact_subscription_url),
        updated_at_ms: cfg.updated_at_ms,
        started_at_ms: rt.started_at_ms,
        restart_count: rt.restart_count,
        binary_found: binary.is_some() || rt.binary_found,
        binary_path: binary
            .map(|p| p.display().to_string())
            .or(rt.binary_path),
        stripped_keys: cfg.stripped_keys,
        last_error: rt.last_error,
        fail_closed: cfg.enabled,
        has_rules: cfg.has_rules,
        mode: cfg.mode,
        rule_count: cfg.rule_count,
    }
}

/// R271/F22③：组装远程 `manage state --view proxy` 的脱敏观察快照。
///
/// 选中节点只在引擎确实运行、且本地控制面在短超时内响应时采集；引擎停止、控制面超时
/// 或平台不支持时 `selections` 为空、`selections_source = "unavailable"`，不因此让整个
/// 状态请求失败。错误文本先经 [`redact_remote_error`] 去除 URL 凭据。
pub async fn remote_observation(
    data_dir: &Path,
) -> nexus_wire::management::ProxyEngineObservation {
    use nexus_wire::management::{ProxyEngineObservation, ProxySelection};

    let view = status(data_dir);
    let mut selections = Vec::new();
    let mut selections_source = "unavailable".to_string();
    if view.running {
        let groups =
            tokio::time::timeout(std::time::Duration::from_secs(2), list_groups(data_dir)).await;
        if let Ok(Ok(groups)) = groups {
            selections = groups
                .into_iter()
                .filter_map(|group| {
                    group.now.map(|node| ProxySelection {
                        group: group.name,
                        node,
                        kind: group.kind,
                    })
                })
                .take(32)
                .collect();
            selections_source = "controller".to_string();
        }
    }
    ProxyEngineObservation {
        enabled: view.enabled,
        running: view.running,
        state: if view.state.is_empty() { "stopped".to_string() } else { view.state },
        mode: view.mode,
        has_rules: view.has_rules,
        rule_count: view.rule_count,
        subscription_name: view.subscription_name,
        selections,
        selections_source,
        restart_count: view.restart_count,
        started_at_ms: view.started_at_ms,
        updated_at_ms: view.updated_at_ms,
        last_error: view.last_error.map(|error| redact_remote_error(&error)),
    }
}

/// 远程诊断错误文本脱敏（R271）：订阅导入/引擎错误里可能直接带出带 token 的订阅 URL
/// （userinfo 或 `?token=` query）。去掉 http(s) URL 的 userinfo、query 与 fragment，
/// 并按字符截断，避免管理端远程读取时把订阅凭据带离目标。
pub(crate) fn redact_remote_error(raw: &str) -> String {
    const MAX_CHARS: usize = 500;

    fn sanitize_url_token(token: &str) -> String {
        let Some((scheme, rest)) = token.split_once("://") else {
            return token.to_string();
        };
        if !matches!(scheme, "http" | "https") {
            return token.to_string();
        }
        let (authority, tail) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        // userinfo 以最后一个 `@` 为界（权威段里 `@` 只可能是 userinfo 分隔符）。
        let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
        let path = tail
            .find(|c| c == '?' || c == '#')
            .map_or(tail, |cut| &tail[..cut]);
        format!("{scheme}://{host}{path}")
    }

    let mut out = String::with_capacity(raw.len().min(MAX_CHARS * 2));
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let tail = &raw[cursor..];
        let next_http = tail.find("http://");
        let next_https = tail.find("https://");
        let relative = match (next_http, next_https) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(relative) = relative else {
            out.push_str(tail);
            break;
        };
        let start = cursor + relative;
        out.push_str(&raw[cursor..start]);
        let url_tail = &raw[start..];
        let end = url_tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(url_tail.len());
        out.push_str(&sanitize_url_token(&url_tail[..end]));
        cursor = start + end;
    }

    if out.chars().count() > MAX_CHARS {
        let truncated: String = out.chars().take(MAX_CHARS).collect();
        format!("{truncated}…")
    } else {
        out
    }
}

/// 验证并保存一份 Clash/Mihomo YAML 订阅（仅清洗校验通过后才覆盖缓存；默认拒绝空订阅覆盖已有有效配置）。
pub fn import_subscription_yaml(
    data_dir: &Path,
    raw_yaml: &str,
    name: Option<String>,
    source_url: Option<String>,
) -> Result<ImportSummary, String> {
    import_subscription_yaml_with_force(data_dir, raw_yaml, name, source_url, false)
}

/// 验证并保存一份 Clash/Mihomo YAML 订阅；`force = false` 时拒绝用空节点列表覆盖现有有效订阅（B-1）。
pub fn import_subscription_yaml_with_force(
    data_dir: &Path,
    raw_yaml: &str,
    name: Option<String>,
    source_url: Option<String>,
    force: bool,
) -> Result<ImportSummary, String> {
    import_subscription_yaml_with_options(data_dir, raw_yaml, name, source_url, force, None)
}

// Some(None) clears a stored override; None leaves it alone for local file imports.
fn import_subscription_yaml_with_options(
    data_dir: &Path,
    raw_yaml: &str,
    name: Option<String>,
    source_url: Option<String>,
    force: bool,
    user_agent: Option<Option<String>>,
) -> Result<ImportSummary, String> {
    let dry_opts = SanitizeOptions {
        socks_port: 17891,
        controller_port: 19091,
        controller_secret: "0123456789abcdef0123456789abcdef".into(),
        allow_ipv6: false,
    };
    let report = sanitize_clash_subscription(raw_yaml, &dry_opts)?;

    let dir = engine_dir(data_dir);
    let mut cfg = load_config(data_dir).unwrap_or_default();

    // B-1：比较新旧有效节点数，防止空订阅（如机场限额耗尽返回 proxies: []）静默覆盖已有可用配置。
    let old_proxy_count = if cfg.proxy_count > 0 {
        cfg.proxy_count
    } else if let Ok(existing_raw) = std::fs::read_to_string(dir.join(RAW_SUB_FILE)) {
        sanitize_clash_subscription(&existing_raw, &dry_opts)
            .map(|r| r.proxy_count)
            .unwrap_or(0)
    } else {
        0
    };
    if !force && report.proxy_count == 0 && old_proxy_count > 0 {
        return Err(format!(
            "新订阅不包含任何可用代理节点（proxies 为空），已拒绝覆盖当前有效配置（原有 {old_proxy_count} 个节点）；如确认清空请显式强制覆盖"
        ));
    }

    create_private_dir(&dir)?;
    atomic_write_private(&dir.join(RAW_SUB_FILE), raw_yaml.as_bytes())?;

    let ts = now_ms();
    cfg.generation = cfg.generation.saturating_add(1);
    cfg.updated_at_ms = Some(ts);
    if let Some(n) = name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        cfg.subscription_name = Some(n);
    }
    if let Some(u) = source_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        if cfg.subscription_url.as_deref() != Some(u.as_str()) {
            cfg.subscription_user_agent = None;
        }
        cfg.subscription_url = Some(u);
    }
    if let Some(ua) = user_agent {
        cfg.subscription_user_agent = ua;
    }
    cfg.stripped_keys = report.stripped_keys.clone();
    cfg.has_proxies = report.has_proxies;
    cfg.proxy_count = report.proxy_count;
    cfg.has_proxy_providers = report.has_proxy_providers;
    cfg.has_proxy_groups = report.has_proxy_groups;
    cfg.has_rules = report.has_rules;
    cfg.mode = Some(report.mode.clone());
    cfg.rule_count = report.rule_count;
    save_config(data_dir, &cfg)?;
    notify_dir(data_dir);

    Ok(ImportSummary {
        subscription_name: cfg.subscription_name.clone(),
        subscription_url_redacted: cfg.subscription_url.as_deref().map(redact_subscription_url),
        stripped_keys: report.stripped_keys,
        has_proxies: report.has_proxies,
        proxy_count: report.proxy_count,
        has_proxy_providers: report.has_proxy_providers,
        has_proxy_groups: report.has_proxy_groups,
        has_rules: report.has_rules,
        mode: Some(report.mode),
        rule_count: report.rule_count,
        updated_at_ms: ts,
        status: status(data_dir),
    })
}

/// 从 HTTP/HTTPS 订阅 URL 拉取 Clash/Mihomo YAML（支持重定向与 gzip），清洗校验后缓存。
pub async fn import_subscription_url(
    data_dir: &Path,
    url: Option<&str>,
    name: Option<String>,
) -> Result<ImportSummary, String> {
    import_subscription_url_with_user_agent(data_dir, url, name, None).await
}

pub async fn import_subscription_url_with_user_agent(
    data_dir: &Path,
    url: Option<&str>,
    name: Option<String>,
    user_agent: Option<&str>,
) -> Result<ImportSummary, String> {
    let saved = load_config(data_dir).unwrap_or_default();
    let saved_url = saved.subscription_url.as_deref();
    let target_url = url.map(str::trim).filter(|s| !s.is_empty())
        .or_else(|| saved_url.filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| "尚未保存订阅地址，请提供订阅 URL 或粘贴 Clash YAML".to_string())?;
    validate_http_url(target_url)?;
    let user_agent = subscription_user_agent(
        user_agent,
        if saved_url == Some(target_url) { saved.subscription_user_agent.as_deref() } else { None },
    )?;
    let raw_bytes = fetch_url(target_url, user_agent.as_deref().unwrap_or(DEFAULT_SUBSCRIPTION_UA)).await?;
    let raw_text = String::from_utf8(raw_bytes)
        .map_err(|_| "订阅响应不是有效的 UTF-8 文本（如为 base64 节点列表，请使用机场提供的 Clash 订阅链接）".to_string())?;
    let existing_name = load_config(data_dir)
        .and_then(|c| c.subscription_name)
        .filter(|s| !s.trim().is_empty());
    let inferred_name = name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if existing_name.is_some() {
                None
            } else {
                Url::parse(target_url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .filter(|h| h.parse::<IpAddr>().is_err())
            }
        });
    import_subscription_yaml_with_options(
        data_dir, &raw_text, inferred_name, Some(target_url.to_owned()), false, Some(user_agent),
    )
}

fn subscription_user_agent(requested: Option<&str>, saved: Option<&str>) -> Result<Option<String>, String> {
    let Some(ua) = requested.or(saved) else { return Ok(None) };
    if ua.len() > 256 || !ua.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err("订阅 User-Agent 必须为不超过 256 字节的 ASCII 可见字符，不允许换行".into());
    }
    let ua = ua.trim();
    Ok((!ua.is_empty()).then(|| ua.to_owned()))
}

/// 开启或关闭本机代理引擎（并通知正在运行的 daemon 立即生效）。
pub fn set_enabled(
    data_dir: &Path,
    enabled: bool,
    binary_path: Option<String>,
) -> Result<EngineStatusView, String> {
    let mut cfg = load_config(data_dir).unwrap_or_default();
    if let Some(p) = binary_path {
        let trimmed = p.trim();
        cfg.binary_path = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if enabled {
        if !engine_dir(data_dir).join(RAW_SUB_FILE).is_file() {
            return Err("尚未导入有效订阅，请先导入 Clash/Mihomo 订阅后再启用代理引擎".into());
        }
        if discover_binary(data_dir, cfg.binary_path.as_deref()).is_none() {
            return Err("未找到可用的本地代理引擎二进制（clash-rs / libclashrs.so）；请安装或构建后重试".into());
        }
    }
    let had_live_pid = load_runtime_state(data_dir).pid.is_some_and(is_pid_alive);
    cfg.enabled = enabled;
    cfg.generation = cfg.generation.saturating_add(1);
    save_config(data_dir, &cfg)?;
    notify_dir(data_dir);

    // A-2：等待同进程 supervisor 收敛 runtime.json（最多 900ms），避免 UI 立刻拿到停用前的旧快照。
    if !enabled && had_live_pid {
        let target_gen = cfg.generation;
        for _ in 0..18 {
            let rt = load_runtime_state(data_dir);
            if rt.generation >= target_gen && rt.state == "stopped" {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(status(data_dir))
}

/// 列出本地代理引擎中的策略组与节点状态。
pub async fn list_groups(data_dir: &Path) -> Result<Vec<ProxyGroupView>, String> {
    let (addr, secret) = controller_endpoint(data_dir)?;
    let (status_code, body) = local_api_request(&addr, &secret, "GET", "/proxies", None).await?;
    if status_code >= 400 {
        return Err(format!("查询代理节点失败（HTTP {status_code}）"));
    }
    let root: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("解析代理引擎节点列表失败：{e}"))?;
    let proxies = root
        .get("proxies")
        .and_then(Value::as_object)
        .ok_or_else(|| "代理引擎返回数据缺少 proxies 字段".to_string())?;

    let mut groups = Vec::new();
    for (name, item) in proxies {
        let kind = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let Some(all) = item.get("all").and_then(Value::as_array) else {
            continue;
        };
        if all.is_empty() {
            continue;
        }
        let selectable = kind.eq_ignore_ascii_case("Selector");
        let now = item.get("now").and_then(Value::as_str).map(str::to_string);
        let mut members = Vec::with_capacity(all.len());
        for member in all {
            let Some(m_name) = member.as_str() else { continue };
            let detail = proxies.get(m_name);
            let m_kind = detail
                .and_then(|d| d.get("type"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let alive = detail.and_then(|d| d.get("alive")).and_then(Value::as_bool);
            let delay_ms = detail
                .and_then(|d| d.get("history"))
                .and_then(Value::as_array)
                .and_then(|h| h.last())
                .and_then(|entry| entry.get("delay"))
                .and_then(Value::as_u64)
                .and_then(|d| (d > 0 && d <= u32::MAX as u64).then_some(d as u32));
            members.push(ProxyMemberView {
                name: m_name.to_string(),
                kind: m_kind,
                delay_ms,
                alive,
            });
        }
        groups.push(ProxyGroupView {
            name: name.clone(),
            kind,
            now,
            selectable,
            members,
        });
    }
    // 将非 GLOBAL 的可手动选择组排前面，GLOBAL 放最后。
    groups.sort_by(|a, b| {
        let a_global = a.name == "GLOBAL";
        let b_global = b.name == "GLOBAL";
        a_global
            .cmp(&b_global)
            .then_with(|| b.selectable.cmp(&a.selectable))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(groups)
}

/// 本地代理引擎当前实际走的出站（R187）：从主策略组顺着各组的 `now` 走到具体节点。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentRoute {
    /// 主策略组（订阅里排第一的、没有被别的组引用的策略组）。
    pub group: String,
    /// 从主策略组到节点经过的组与节点，首项是 `group`，末项是 `node`。
    pub chain: Vec<String>,
    /// 最终的具体节点（可能是 `DIRECT` / `REJECT`）。
    pub node: String,
    /// 节点最近一次测得的延迟；没测过或失败时为空（不编造）。
    pub delay_ms: Option<u32>,
}

/// 链条最多走几层，防止配置里的组互相引用成环。
const MAX_ROUTE_DEPTH: usize = 8;

fn is_group(item: &Value) -> bool {
    item.get("all").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
}

/// 兜底规则（`MATCH`）指向的策略组或出站：从 Clash REST `GET /rules` 的回应里找（纯函数，R187）。
pub fn match_target_from_rules(root: &Value) -> Option<String> {
    root.get("rules")?
        .as_array()?
        .iter()
        .rev()
        .find(|r| r.get("type").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("Match")))?
        .get("proxy")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
}

/// 从 Clash REST `GET /proxies` 的回应里找出当前实际走的节点（纯函数，R187）。
///
/// 主策略组：`main_hint`（兜底规则 `MATCH` 指向的策略组）存在且是策略组时用它；否则按 `GLOBAL.all`
/// 的顺序（即订阅里的顺序）取第一个策略组。没有 `GLOBAL` 又没有可用提示时不猜。
/// 顺着各组的 `now` 走：下一跳不在列表里（来自 proxy-provider 的节点）就当它是节点；
/// 某个组没有 `now`（负载均衡、链式等）就停在这个组。成环时不猜。
pub fn current_route_from_proxies(root: &Value, main_hint: Option<&str>) -> Option<CurrentRoute> {
    let proxies = root.get("proxies")?.as_object()?;
    let group = match main_hint.filter(|h| *h != "GLOBAL" && proxies.get(*h).is_some_and(is_group)) {
        Some(hint) => hint.to_string(),
        None => proxies
            .get("GLOBAL")?
            .get("all")?
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find(|name| *name != "GLOBAL" && proxies.get(*name).is_some_and(is_group))?
            .to_string(),
    };
    let mut chain = vec![group.clone()];
    for _ in 0..MAX_ROUTE_DEPTH {
        let current = chain.last()?.as_str();
        let Some(item) = proxies.get(current) else { break };
        if !is_group(item) {
            break;
        }
        let Some(next) = item.get("now").and_then(Value::as_str).filter(|n| !n.is_empty()) else {
            break;
        };
        if chain.iter().any(|seen| seen == next) {
            return None;
        }
        chain.push(next.to_string());
    }
    let node = chain.last()?.clone();
    let delay_ms = proxies
        .get(node.as_str())
        .and_then(|d| d.get("history"))
        .and_then(Value::as_array)
        .and_then(|h| h.last())
        .and_then(|entry| entry.get("delay"))
        .and_then(Value::as_u64)
        .and_then(|d| (d > 0 && d <= u32::MAX as u64).then_some(d as u32));
    Some(CurrentRoute { group, chain, node, delay_ms })
}

/// 兜底规则指向谁，按引擎进程缓存：规则只在引擎重启（换订阅、换配置）时变。
/// 键：数据目录；值：（引擎 pid，启动时间，兜底规则指向）。
type MatchTargetCache = HashMap<PathBuf, (Option<u32>, Option<u64>, Option<String>)>;
static MATCH_TARGET_CACHE: OnceLock<Mutex<MatchTargetCache>> = OnceLock::new();

async fn match_target(data_dir: &Path, addr: &str, secret: &str) -> Option<String> {
    let rt = load_runtime_state(data_dir);
    let key = (rt.pid, rt.started_at_ms);
    let cache = MATCH_TARGET_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some((pid, started, target)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(data_dir) {
        if (*pid, *started) == key {
            return target.clone();
        }
    }
    // 请求失败（超时等）不缓存，下次再问。
    let (code, body) = local_api_request(addr, secret, "GET", "/rules", None).await.ok()?;
    let target = if code < 400 {
        serde_json::from_slice::<Value>(&body).ok().as_ref().and_then(match_target_from_rules)
    } else {
        None
    };
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(data_dir.to_path_buf(), (key.0, key.1, target.clone()));
    target
}

/// 问本机代理引擎当前实际走的节点（R187）。引擎没在跑、没有策略组或解析不出时返回错误或 `None`。
pub async fn current_route(data_dir: &Path, timeout: Duration) -> Result<Option<CurrentRoute>, String> {
    let (addr, secret) = controller_endpoint(data_dir)?;
    tokio::time::timeout(timeout, async {
        let hint = match_target(data_dir, &addr, &secret).await;
        let (code, body) = local_api_request(&addr, &secret, "GET", "/proxies", None).await?;
        if code >= 400 {
            return Err(format!("查询代理节点失败（HTTP {code}）"));
        }
        let root: Value = serde_json::from_slice(&body).map_err(|e| format!("解析代理引擎节点列表失败：{e}"))?;
        Ok(current_route_from_proxies(&root, hint.as_deref()))
    })
    .await
    .map_err(|_| "本地代理引擎控制请求超时".to_string())?
}

/// 切换策略组的当前选中节点。
pub async fn select_proxy(data_dir: &Path, group: &str, proxy: &str) -> Result<(), String> {
    let group = group.trim();
    let proxy = proxy.trim();
    if group.is_empty() || proxy.is_empty() || group.len() > 256 || proxy.len() > 256 {
        return Err("策略组名或节点名无效".into());
    }
    let (addr, secret) = controller_endpoint(data_dir)?;
    let path = format!("/proxies/{}", percent_encode(group));
    let payload = serde_json::to_vec(&json!({ "name": proxy }))
        .map_err(|e| format!("编码切换请求失败：{e}"))?;
    let (code, body) = local_api_request(&addr, &secret, "PUT", &path, Some(&payload)).await?;
    if code >= 400 {
        let detail = String::from_utf8_lossy(&body);
        return Err(format!("切换节点失败（HTTP {code}）：{}", detail.trim()));
    }
    Ok(())
}

/// 测试单个节点或策略组的真实连通延迟（毫秒）。
pub async fn test_delay(
    data_dir: &Path,
    name: &str,
    is_group: bool,
    test_url: Option<&str>,
    timeout_ms: Option<u32>,
) -> Result<Value, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 256 {
        return Err("节点或策略组名称无效".into());
    }
    let url = test_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_DELAY_URL);
    validate_http_url(url)?;
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_DELAY_TIMEOUT_MS)
        .clamp(500, MAX_DELAY_TIMEOUT_MS);
    let (addr, secret) = controller_endpoint(data_dir)?;
    let prefix = if is_group { "/group/" } else { "/proxies/" };
    let path = format!(
        "{prefix}{}/delay?timeout={timeout}&url={}",
        percent_encode(name),
        percent_encode(url)
    );
    let (code, body) = local_api_request(&addr, &secret, "GET", &path, None).await?;
    if code >= 400 {
        let detail = String::from_utf8_lossy(&body);
        return Err(format!("延迟测试失败（HTTP {code}）：{}", detail.trim()));
    }
    let parsed: Value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&body) }));
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// 订阅命中可观测性（R190）
//
// 数据来源：clash-rs external-controller 的 `GET /connections`（与 `/proxies`、`/rules`
// 同一本机回环通道，secret 不出本机）。supervisor 伴随轮询每 1s 差分采集；短连接（<1s）
// 可能漏采，这是轮询方案的已知边界，对外一律标注「采样」。
// 只记 host（域名/IP）+ 端口 + 规则归因 + 流量计数，不记 URL/路径/query/源地址/内容。
//
// CLI 与 UI 的读取方式与现有 proxy-engine 命令一致：直读 data_dir（落盘快照
// `proxy-engine/hits.json`），不走 daemon ctl；同进程时经进程内 store 读到最新数据，
// 跨进程靠落盘快照（节流 ≥5s）+ generation 同步清空/记录开关，避免 daemon 把已清空的
// 记录写回来。

const HITS_FILE: &str = "hits.json";
const HITS_CAPACITY: usize = 2000;
const HITS_PERSIST_INTERVAL_MS: u64 = 5_000;
const HITS_POLL_INTERVAL: Duration = Duration::from_secs(1);
const HITS_POLL_TIMEOUT: Duration = Duration::from_secs(2);

/// 一条流量决策记录（R190）。`chain` 末端为实际节点，DIRECT/REJECT 为单元素。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDecision {
    pub at_ms: u64,
    pub host: String,
    pub port: u16,
    pub network: String,
    pub rule_type: String,
    pub rule_payload: String,
    pub chain: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub closed: bool,
}

/// 按规则聚合的命中统计。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitAgg {
    pub rule_type: String,
    pub payload: String,
    pub count: u64,
    pub upload: u64,
    pub download: u64,
    pub last_at_ms: u64,
    /// 最近命中的域名（新的在前，最多 20 个）。
    pub recent_hosts: Vec<String>,
}

/// 按域名 / 策略组 / 节点聚合的命中统计。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameHitAgg {
    pub name: String,
    pub count: u64,
    pub upload: u64,
    pub download: u64,
    pub last_at_ms: u64,
}

/// 引擎规则全集里的一条（`GET /rules`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRef {
    pub rule_type: String,
    pub payload: String,
    pub target: String,
}

/// 规则全集与命中聚合合并后的一行（管理页规则列表用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllRuleStat {
    pub rule_type: String,
    pub payload: String,
    pub target: String,
    pub count: u64,
    pub upload: u64,
    pub download: u64,
    pub last_at_ms: u64,
    pub recent_hosts: Vec<String>,
    pub never_hit: bool,
}

/// 最近决策视图（CLI `hits` / 管理页）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HitsView {
    pub engine_enabled: bool,
    pub engine_running: bool,
    pub recording: bool,
    pub total: u64,
    pub recent: Vec<FlowDecision>,
}

/// 聚合统计视图（CLI `stats` / 管理页 / doctor 摘要）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HitsStatsView {
    pub engine_enabled: bool,
    pub engine_running: bool,
    pub recording: bool,
    pub total: u64,
    pub direct: u64,
    pub proxy: u64,
    pub reject: u64,
    pub direct_ratio: f64,
    pub proxy_ratio: f64,
    pub reject_ratio: f64,
    pub upload: u64,
    pub download: u64,
    pub rules: Vec<RuleHitAgg>,
    pub hosts: Vec<NameHitAgg>,
    pub groups: Vec<NameHitAgg>,
    pub nodes: Vec<NameHitAgg>,
    /// 引擎运行时由 `GET /rules` 全集减去命中集；引擎未运行或查询失败时为 `None`（不编造）。
    pub never_hit: Option<Vec<RuleRef>>,
    /// 规则全集 + 命中计数（含从未命中标识）；同上，拿不到全集时为 `None`。
    pub all_rules: Option<Vec<AllRuleStat>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredRecord {
    id: String,
    #[serde(flatten)]
    decision: FlowDecision,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HitsSnapshot {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    generation: u64,
    #[serde(default = "default_true")]
    recording: bool,
    #[serde(default)]
    persisted_at_ms: u64,
    #[serde(default)]
    total: u64,
    #[serde(default)]
    direct: u64,
    #[serde(default)]
    proxy: u64,
    #[serde(default)]
    reject: u64,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    records: Vec<StoredRecord>,
    #[serde(default)]
    rules: Vec<RuleHitAgg>,
    #[serde(default)]
    hosts: Vec<NameHitAgg>,
    #[serde(default)]
    groups: Vec<NameHitAgg>,
    #[serde(default)]
    nodes: Vec<NameHitAgg>,
}

impl Default for HitsSnapshot {
    fn default() -> Self {
        Self {
            version: 1,
            generation: 0,
            recording: true,
            persisted_at_ms: 0,
            total: 0,
            direct: 0,
            proxy: 0,
            reject: 0,
            upload: 0,
            download: 0,
            records: Vec::new(),
            rules: Vec::new(),
            hosts: Vec::new(),
            groups: Vec::new(),
            nodes: Vec::new(),
        }
    }
}

/// 进程内命中存储：环形缓冲 + 增量聚合。落盘与恢复见 `persist_hits` / `load_hits_snapshot`。
#[derive(Debug)]
pub struct HitsStore {
    generation: u64,
    recording: bool,
    total: u64,
    direct: u64,
    proxy: u64,
    reject: u64,
    upload: u64,
    download: u64,
    records: VecDeque<StoredRecord>,
    /// 仍打开的连接（流量增量归因用）；恢复时一律视为已关闭，不跨重启续记。
    open: HashMap<String, FlowDecision>,
    rules: HashMap<(String, String), RuleHitAgg>,
    hosts: HashMap<String, NameHitAgg>,
    groups: HashMap<String, NameHitAgg>,
    nodes: HashMap<String, NameHitAgg>,
    dirty: bool,
    persisted_at_ms: u64,
    last_persist_ms: u64,
    /// 上次见到的 hits.json 文件戳（mtime 纳秒, 长度），避免每秒轮询全量解析快照。
    file_stamp: Option<(u128, u64)>,
}

impl Default for HitsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HitsStore {
    pub fn new() -> Self {
        Self {
            generation: 0,
            recording: true,
            total: 0,
            direct: 0,
            proxy: 0,
            reject: 0,
            upload: 0,
            download: 0,
            records: VecDeque::new(),
            open: HashMap::new(),
            rules: HashMap::new(),
            hosts: HashMap::new(),
            groups: HashMap::new(),
            nodes: HashMap::new(),
            dirty: false,
            persisted_at_ms: 0,
            last_persist_ms: 0,
            file_stamp: None,
        }
    }

    fn from_snapshot(snap: HitsSnapshot) -> Self {
        let mut store = Self::new();
        store.generation = snap.generation;
        store.recording = snap.recording;
        store.total = snap.total;
        store.direct = snap.direct;
        store.proxy = snap.proxy;
        store.reject = snap.reject;
        store.upload = snap.upload;
        store.download = snap.download;
        store.persisted_at_ms = snap.persisted_at_ms;
        store.last_persist_ms = snap.persisted_at_ms;
        for mut record in snap.records {
            record.decision.closed = true;
            store.records.push_back(record);
        }
        while store.records.len() > HITS_CAPACITY {
            store.records.pop_front();
        }
        store.rules = snap
            .rules
            .into_iter()
            .map(|r| ((r.rule_type.clone(), r.payload.clone()), r))
            .collect();
        store.hosts = snap.hosts.into_iter().map(|h| (h.name.clone(), h)).collect();
        store.groups = snap.groups.into_iter().map(|g| (g.name.clone(), g)).collect();
        store.nodes = snap.nodes.into_iter().map(|n| (n.name.clone(), n)).collect();
        store
    }

    fn to_snapshot(&self, persisted_at_ms: u64) -> HitsSnapshot {
        HitsSnapshot {
            version: 1,
            generation: self.generation,
            recording: self.recording,
            persisted_at_ms,
            total: self.total,
            direct: self.direct,
            proxy: self.proxy,
            reject: self.reject,
            upload: self.upload,
            download: self.download,
            records: self.records.iter().cloned().collect(),
            rules: self.sorted_rules(),
            hosts: sorted_names(&self.hosts),
            groups: sorted_names(&self.groups),
            nodes: sorted_names(&self.nodes),
        }
    }

    fn sorted_rules(&self) -> Vec<RuleHitAgg> {
        let mut rules: Vec<RuleHitAgg> = self.rules.values().cloned().collect();
        rules.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.last_at_ms.cmp(&a.last_at_ms))
                .then_with(|| a.rule_type.cmp(&b.rule_type))
                .then_with(|| a.payload.cmp(&b.payload))
        });
        rules
    }

    /// 记录一条新决策（计数 + 初始流量）。
    pub fn record_new(&mut self, id: String, decision: FlowDecision) {
        if self.open.contains_key(&id) {
            return;
        }
        self.total = self.total.saturating_add(1);
        match decision.chain.last().map(String::as_str) {
            Some("DIRECT") => self.direct = self.direct.saturating_add(1),
            Some("REJECT") | Some("REJECT-DROP") => self.reject = self.reject.saturating_add(1),
            _ => self.proxy = self.proxy.saturating_add(1),
        }
        let at = decision.at_ms;
        let rule = self
            .rules
            .entry((decision.rule_type.clone(), decision.rule_payload.clone()))
            .or_insert_with(|| RuleHitAgg {
                rule_type: decision.rule_type.clone(),
                payload: decision.rule_payload.clone(),
                ..Default::default()
            });
        rule.count = rule.count.saturating_add(1);
        rule.last_at_ms = rule.last_at_ms.max(at);
        if !decision.host.is_empty() {
            rule.recent_hosts.retain(|h| h != &decision.host);
            rule.recent_hosts.insert(0, decision.host.clone());
            rule.recent_hosts.truncate(20);
        }
        bump_name(&mut self.hosts, &decision.host, at);
        if let Some(group) = decision.chain.first() {
            bump_name(&mut self.groups, group, at);
        }
        if let Some(node) = decision.chain.last() {
            bump_name(&mut self.nodes, node, at);
        }
        let (upload, download) = (decision.upload, decision.download);
        let mut stored = decision.clone();
        stored.upload = 0;
        stored.download = 0;
        stored.closed = false;
        self.open.insert(id.clone(), stored.clone());
        self.records.push_back(StoredRecord { id: id.clone(), decision: stored });
        while self.records.len() > HITS_CAPACITY {
            self.records.pop_front();
        }
        self.dirty = true;
        self.apply_traffic(&id, upload, download, false);
    }

    /// 用最新累计流量补全一条已记录决策（增量计入聚合）；`closed` 时移出打开集。
    pub fn apply_traffic(&mut self, id: &str, upload: u64, download: u64, closed: bool) {
        let Some(current) = self.open.get(id).cloned() else {
            return;
        };
        let up_delta = upload.saturating_sub(current.upload);
        let down_delta = download.saturating_sub(current.download);
        if up_delta > 0 || down_delta > 0 {
            self.upload = self.upload.saturating_add(up_delta);
            self.download = self.download.saturating_add(down_delta);
            if let Some(rule) = self.rules.get_mut(&(current.rule_type.clone(), current.rule_payload.clone())) {
                rule.upload = rule.upload.saturating_add(up_delta);
                rule.download = rule.download.saturating_add(down_delta);
            }
            add_name_traffic(&mut self.hosts, &current.host, up_delta, down_delta);
            if let Some(group) = current.chain.first() {
                add_name_traffic(&mut self.groups, group, up_delta, down_delta);
            }
            if let Some(node) = current.chain.last() {
                add_name_traffic(&mut self.nodes, node, up_delta, down_delta);
            }
            self.dirty = true;
        }
        if let Some(open) = self.open.get_mut(id) {
            open.upload = open.upload.max(upload);
            open.download = open.download.max(download);
            open.closed = closed;
        }
        if let Some(record) = self.records.iter_mut().rev().find(|r| r.id == id) {
            record.decision.upload = record.decision.upload.max(upload);
            record.decision.download = record.decision.download.max(download);
            if closed {
                record.decision.closed = true;
            }
        }
        if closed {
            self.open.remove(id);
            self.dirty = true;
        }
    }

    pub fn apply_diff(&mut self, diff: ConnectionDiff) {
        for (id, decision) in diff.new {
            self.record_new(id, decision);
        }
        for update in diff.updates {
            self.apply_traffic(&update.id, update.upload, update.download, update.closed);
        }
    }

    /// 引擎停止/记录关闭时把仍打开的记录标为已关闭（流量以最后一次采样为准）。
    pub fn finalize_open(&mut self) {
        if self.open.is_empty() {
            return;
        }
        let ids: Vec<String> = self.open.keys().cloned().collect();
        for id in ids {
            if let Some(current) = self.open.get(&id).cloned() {
                self.apply_traffic(&id, current.upload, current.download, true);
            }
        }
        self.dirty = true;
    }

    pub fn clear(&mut self) {
        self.total = 0;
        self.direct = 0;
        self.proxy = 0;
        self.reject = 0;
        self.upload = 0;
        self.download = 0;
        self.records.clear();
        self.open.clear();
        self.rules.clear();
        self.hosts.clear();
        self.groups.clear();
        self.nodes.clear();
        self.dirty = true;
    }

    pub fn recent(&self, limit: usize) -> Vec<FlowDecision> {
        self.records.iter().rev().take(limit).map(|r| r.decision.clone()).collect()
    }
}

fn bump_name(map: &mut HashMap<String, NameHitAgg>, name: &str, at_ms: u64) {
    if name.is_empty() {
        return;
    }
    let entry = map.entry(name.to_string()).or_insert_with(|| NameHitAgg {
        name: name.to_string(),
        ..Default::default()
    });
    entry.count = entry.count.saturating_add(1);
    entry.last_at_ms = entry.last_at_ms.max(at_ms);
}

fn add_name_traffic(map: &mut HashMap<String, NameHitAgg>, name: &str, up: u64, down: u64) {
    if let Some(entry) = map.get_mut(name) {
        entry.upload = entry.upload.saturating_add(up);
        entry.download = entry.download.saturating_add(down);
    }
}

fn sorted_names(map: &HashMap<String, NameHitAgg>) -> Vec<NameHitAgg> {
    let mut names: Vec<NameHitAgg> = map.values().cloned().collect();
    names.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.last_at_ms.cmp(&a.last_at_ms))
            .then_with(|| a.name.cmp(&b.name))
    });
    names
}

/// 把 clash-rs 的规则类型（`DomainSuffix` / `DOMAIN-SUFFIX` / `Match` 等）归一为大写连字符形式，
/// 使 `/connections`、`/rules` 与运行配置 YAML 三处能对齐比较。
pub fn normalize_rule_type(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase().replace('_', "-");
    match upper.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "GEOIP" | "GEOSITE"
        | "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "DST-PORT" | "SRC-PORT" | "PROCESS-NAME"
        | "PROCESS-PATH" | "RULE-SET" | "MATCH" | "FINAL" | "AND" | "OR" | "NOT" | "IN-TYPE"
        | "IN-NAME" | "IN-USER" | "NETWORK" | "UID" | "DSCP" => {
            return if upper == "FINAL" { "MATCH".into() } else { upper };
        }
        _ => {}
    }
    // CamelCase → KEBAB-CASE（DomainSuffix → DOMAIN-SUFFIX、IPCidr → IP-CIDR）。
    let mut out = String::new();
    let chars: Vec<char> = raw.trim().chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower) {
                out.push('-');
            }
        }
        if *ch == '_' || *ch == ' ' {
            out.push('-');
        } else {
            out.extend(ch.to_uppercase());
        }
    }
    out.replace("IPCIDR6", "IP-CIDR6").replace("IPCIDR", "IP-CIDR").replace("GEO-IP", "GEOIP").replace("GEO-SITE", "GEOSITE")
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// 清洗连接 host：只保留主机名/IP 本身。
/// `example.com/path?token=x#frag`、`user:pass@example.com:443`、`[fd00::1]:443`
/// 分别收敛为 `example.com`、`example.com`、`fd00::1`；裸 IPv6（含冒号）原样保留，
/// 不能按域名那样在第一个 `:` 处截断。
fn clean_connection_host(raw: &str) -> &str {
    let host = raw.trim();
    // 路径 / query / fragment 及其后内容一律切除（可能含 token 等敏感串）。
    let host = host.split(['/', '?', '#']).next().unwrap_or(host);
    // userinfo（`user:pass@`）切除，只留 `@` 之后的主机部分。
    let host = host.rsplit('@').next().unwrap_or(host);
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    // 域名或 IPv4 后跟 `:端口`：切除冒号及其后内容。
    host.split(':').next().unwrap_or(host)
}

fn parse_connection(item: &Value, now_ms: u64) -> Option<(String, FlowDecision)> {
    let id = item.get("id").and_then(Value::as_str)?.trim().to_string();
    if id.is_empty() {
        return None;
    }
    let metadata = item.get("metadata");
    let host = metadata
        .and_then(|m| m.get("host"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .or_else(|| {
            metadata
                .and_then(|m| m.get("destinationIP"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|h| !h.is_empty())
        })?;
    // 只记 host：切除路径/query/fragment/userinfo/端口残留，绝不把 URL 记进来。
    let host = clean_connection_host(host);
    if host.is_empty() || host.chars().any(char::is_control) {
        return None;
    }
    let port = metadata
        .and_then(|m| m.get("destinationPort"))
        .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    let network = metadata
        .and_then(|m| m.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    // clash-rs /connections 的 chains 是叶子在前（真实样本：嵌套组为
    // ["node-a", "Proxy", "Nested"]，2026-12-16 InstaBox box 验证 M1）；
    // 内部 FlowDecision.chain 约定组在前、节点在末端，与域名测试 chain 一致，故反转。
    let mut chain: Vec<String> = item
        .get("chains")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| truncate_chars(s.trim(), 256))
                .filter(|s| !s.is_empty())
                .take(16)
                .collect()
        })
        .unwrap_or_default();
    chain.reverse();
    let at_ms = item
        .get("start")
        .and_then(Value::as_str)
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.timestamp_millis().max(0) as u64)
        .filter(|t| *t > 0)
        .unwrap_or(now_ms);
    Some((
        id,
        FlowDecision {
            at_ms,
            host: truncate_chars(host, 253),
            port,
            network: if network == "udp" { "udp".into() } else { "tcp".into() },
            rule_type: normalize_rule_type(item.get("rule").and_then(Value::as_str).unwrap_or("MATCH")),
            rule_payload: truncate_chars(
                item.get("rulePayload").and_then(Value::as_str).unwrap_or_default().trim(),
                512,
            ),
            chain,
            upload: item.get("upload").and_then(Value::as_u64).unwrap_or(0),
            download: item.get("download").and_then(Value::as_u64).unwrap_or(0),
            closed: false,
        },
    ))
}

/// 一次差分的结果：新出现的连接 + 已有连接的流量补全/关闭。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionDiff {
    pub new: Vec<(String, FlowDecision)>,
    pub updates: Vec<ConnectionUpdate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionUpdate {
    pub id: String,
    pub upload: u64,
    pub download: u64,
    pub closed: bool,
}

/// 差分采集纯函数：上轮快照 + 本轮 `GET /connections` JSON → 本轮快照 + 新决策/关闭补全。
/// 两次采样之间出现又消失的短连接不在任何一轮快照里，会被漏采（采样边界）。
pub fn diff_connections(
    prev: &HashMap<String, FlowDecision>,
    root: &Value,
    now_ms: u64,
) -> (HashMap<String, FlowDecision>, ConnectionDiff) {
    let items = root
        .get("connections")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| root.as_array().cloned())
        .unwrap_or_default();
    let mut current: HashMap<String, FlowDecision> = HashMap::new();
    let mut diff = ConnectionDiff::default();
    for item in &items {
        let Some((id, decision)) = parse_connection(item, now_ms) else {
            continue;
        };
        match prev.get(&id) {
            None => diff.new.push((id.clone(), decision.clone())),
            Some(old) => {
                if decision.upload != old.upload || decision.download != old.download {
                    diff.updates.push(ConnectionUpdate {
                        id: id.clone(),
                        upload: decision.upload,
                        download: decision.download,
                        closed: false,
                    });
                }
            }
        }
        current.insert(id, decision);
    }
    for (id, old) in prev {
        if !current.contains_key(id) {
            diff.updates.push(ConnectionUpdate {
                id: id.clone(),
                upload: old.upload,
                download: old.download,
                closed: true,
            });
        }
    }
    (current, diff)
}

// ---- 落盘与进程内 store 注册表 ----

static HITS_STORES: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<HitsStore>>>>> = OnceLock::new();

/// hits.json 的加载结果。区分「文件不存在（首次运行，默认记录开）」与
/// 「文件存在但解析失败」：后者绝不能默认 `recording=true`，否则用户已关闭的
/// 记录会因文件损坏/撕裂读而悄悄复活。损坏时尽量抢救可读的开关与 generation，
/// 抢救不到则回落 `recording=false`（fail-closed）并报错日志。
enum HitsSnapshotLoad {
    Missing,
    Loaded(HitsSnapshot),
    /// 携带抢救出的快照（记录为空，开关/generation 为可读值或 fail-closed 默认）。
    Corrupt(HitsSnapshot),
}

fn salvage_hits_snapshot(bytes: &[u8]) -> HitsSnapshot {
    let mut snap = HitsSnapshot { recording: false, ..Default::default() };
    if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
        if let Some(recording) = value.get("recording").and_then(Value::as_bool) {
            snap.recording = recording;
        }
        if let Some(generation) = value.get("generation").and_then(Value::as_u64) {
            snap.generation = generation;
        }
    }
    snap
}

fn load_hits_snapshot_state(data_dir: &Path) -> HitsSnapshotLoad {
    let path = engine_dir(data_dir).join(HITS_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HitsSnapshotLoad::Missing,
        Err(e) => {
            eprintln!(
                "nexus proxy-engine: 读取订阅命中记录 {} 失败（{e}），记录开关回落为关",
                path.display()
            );
            return HitsSnapshotLoad::Corrupt(HitsSnapshot { recording: false, ..Default::default() });
        }
    };
    match serde_json::from_slice::<HitsSnapshot>(&bytes) {
        Ok(snap) => HitsSnapshotLoad::Loaded(snap),
        Err(e) => {
            let salvage = salvage_hits_snapshot(&bytes);
            eprintln!(
                "nexus proxy-engine: 订阅命中记录 {} 解析失败（{e}），保留可读开关={}、generation={}，其余记录丢弃",
                path.display(),
                salvage.recording,
                salvage.generation
            );
            HitsSnapshotLoad::Corrupt(salvage)
        }
    }
}

#[cfg(test)]
fn load_hits_snapshot(data_dir: &Path) -> Option<HitsSnapshot> {
    match load_hits_snapshot_state(data_dir) {
        HitsSnapshotLoad::Loaded(snap) => Some(snap),
        _ => None,
    }
}

fn hits_store(data_dir: &Path) -> Arc<Mutex<HitsStore>> {
    let map = HITS_STORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(data_dir.to_path_buf())
        .or_insert_with(|| {
            // 首次运行（文件不存在）默认记录开；文件损坏则采用抢救快照
            // （开关可读则保留、不可读回落为关），不默认打开记录。
            let store = match load_hits_snapshot_state(data_dir) {
                HitsSnapshotLoad::Missing => HitsStore::new(),
                HitsSnapshotLoad::Loaded(snap) | HitsSnapshotLoad::Corrupt(snap) => {
                    HitsStore::from_snapshot(snap)
                }
            };
            Arc::new(Mutex::new(store))
        })
        .clone()
}

/// 跨进程同步：别的进程清空/切换记录开关会 bump generation 并落盘，这里整表采用其快照
/// （清空意图优先于本进程未落盘的 ≤5s 数据）；无本地未落盘数据时也采用更新的落盘快照。
fn hits_file_stamp(data_dir: &Path) -> Option<(u128, u64)> {
    let meta = std::fs::metadata(engine_dir(data_dir).join(HITS_FILE)).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((modified, meta.len()))
}

fn sync_hits_store(data_dir: &Path, store: &mut HitsStore) {
    let stamp = hits_file_stamp(data_dir);
    if stamp.is_some() && stamp == store.file_stamp {
        return;
    }
    match load_hits_snapshot_state(data_dir) {
        HitsSnapshotLoad::Missing => {}
        HitsSnapshotLoad::Loaded(snap) => {
            // 只采用更新的 generation；文件 generation 更旧说明是竞态下被旧写覆盖，
            // 采用它会让已清空/已关闭的状态复活。同 generation 时无本地未落盘数据
            // 才采用更新的落盘快照（别的进程采集落盘）。
            if snap.generation > store.generation
                || (snap.generation == store.generation
                    && !store.dirty
                    && snap.persisted_at_ms > store.persisted_at_ms)
            {
                *store = HitsStore::from_snapshot(snap);
            }
        }
        HitsSnapshotLoad::Corrupt(salvage) => {
            if salvage.generation > store.generation {
                *store = HitsStore::from_snapshot(salvage);
            } else if store.recording && !salvage.recording {
                // 损坏文件里开关为关（或不可读回落为关）：保留内存记录，
                // 但立即停记并收尾，不让已关闭的记录因解析失败继续。
                store.finalize_open();
                store.recording = false;
            }
        }
    }
    store.file_stamp = stamp;
}

fn persist_hits(data_dir: &Path, store: &mut HitsStore) -> Result<(), String> {
    let dir = engine_dir(data_dir);
    create_private_dir(&dir)?;
    // 落盘前复查文件 generation：别的进程在我们上次同步之后清空/切换开关并
    // bump 了 generation 时，放弃本次写并整表采用文件快照，避免旧数据写回
    // 把清空/关闭意图覆盖掉。（无文件锁，复查到 rename 之间仍有极小窗口；
    // sync 只采用更新 generation，旧写即使落盘也不会被其他进程采用。）
    match load_hits_snapshot_state(data_dir) {
        HitsSnapshotLoad::Loaded(snap) if snap.generation > store.generation => {
            *store = HitsStore::from_snapshot(snap);
            store.file_stamp = hits_file_stamp(data_dir);
            return Ok(());
        }
        HitsSnapshotLoad::Corrupt(salvage) if salvage.generation > store.generation => {
            *store = HitsStore::from_snapshot(salvage);
            store.file_stamp = hits_file_stamp(data_dir);
            return Ok(());
        }
        HitsSnapshotLoad::Corrupt(salvage)
            if !salvage.recording && store.recording && salvage.generation >= store.generation =>
        {
            // 损坏文件显示记录已关（或开关不可读）：先停记，再继续落盘把文件修复为
            // recording=false 的完好快照，不把开关写回开。
            store.finalize_open();
            store.recording = false;
        }
        _ => {}
    }
    let persisted_at = now_ms();
    let bytes = serde_json::to_vec(&store.to_snapshot(persisted_at))
        .map_err(|e| format!("编码订阅命中记录失败：{e}"))?;
    atomic_write_private(&dir.join(HITS_FILE), &bytes)?;
    store.dirty = false;
    store.persisted_at_ms = persisted_at;
    store.last_persist_ms = persisted_at;
    store.file_stamp = hits_file_stamp(data_dir);
    Ok(())
}

fn with_hits_store<R>(data_dir: &Path, f: impl FnOnce(&mut HitsStore) -> R) -> R {
    let store = hits_store(data_dir);
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    sync_hits_store(data_dir, &mut guard);
    f(&mut guard)
}

/// 是否正在记录订阅命中（默认开，持久化在 hits.json）。
pub fn hits_recording(data_dir: &Path) -> bool {
    with_hits_store(data_dir, |store| store.recording)
}

/// 开/关记录。关闭时把仍打开的记录收尾；开关落盘并 bump generation 通知 daemon。
pub fn hits_set_recording(data_dir: &Path, on: bool) -> Result<bool, String> {
    let store = hits_store(data_dir);
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    sync_hits_store(data_dir, &mut guard);
    if !on {
        guard.finalize_open();
    }
    guard.recording = on;
    guard.generation = guard.generation.saturating_add(1);
    guard.dirty = true;
    persist_hits(data_dir, &mut guard)?;
    // 竞态下 persist 可能放弃本次写并采用别的进程更新的快照，如实返回实际开关。
    Ok(guard.recording)
}

/// 清空全部命中记录与聚合。落盘文件保留为空快照（generation 墓碑），
/// 否则 daemon 进程内旧数据会在下次落盘时把已清空的记录写回来。
pub fn hits_clear(data_dir: &Path) -> Result<(), String> {
    let store = hits_store(data_dir);
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    sync_hits_store(data_dir, &mut guard);
    guard.clear();
    guard.generation = guard.generation.saturating_add(1);
    persist_hits(data_dir, &mut guard)
}

/// 最近决策（新的在前）。
pub fn hits_recent(data_dir: &Path, limit: usize) -> HitsView {
    let st = status(data_dir);
    with_hits_store(data_dir, |store| HitsView {
        engine_enabled: st.enabled,
        engine_running: st.running,
        recording: store.recording,
        total: store.total,
        recent: store.recent(limit.min(HITS_CAPACITY)),
    })
}

fn stats_view(data_dir: &Path, store: &HitsStore) -> HitsStatsView {
    let st = status(data_dir);
    let ratio = |n: u64| if store.total == 0 { 0.0 } else { n as f64 / store.total as f64 };
    HitsStatsView {
        engine_enabled: st.enabled,
        engine_running: st.running,
        recording: store.recording,
        total: store.total,
        direct: store.direct,
        proxy: store.proxy,
        reject: store.reject,
        direct_ratio: ratio(store.direct),
        proxy_ratio: ratio(store.proxy),
        reject_ratio: ratio(store.reject),
        upload: store.upload,
        download: store.download,
        rules: store.sorted_rules(),
        hosts: sorted_names(&store.hosts),
        groups: sorted_names(&store.groups),
        nodes: sorted_names(&store.nodes),
        never_hit: None,
        all_rules: None,
    }
}

/// 聚合统计（不查引擎规则全集；doctor 摘要用）。
pub fn hits_stats_sync(data_dir: &Path) -> HitsStatsView {
    with_hits_store(data_dir, |store| stats_view(data_dir, store))
}

/// 从未命中规则：规则全集减去聚合命中集（纯函数）。
pub fn never_hit_rules(all: &[RuleRef], agg: &[RuleHitAgg]) -> Vec<RuleRef> {
    let hit: std::collections::HashSet<(String, String)> = agg
        .iter()
        .filter(|r| r.count > 0)
        .map(|r| (r.rule_type.clone(), r.payload.to_ascii_lowercase()))
        .collect();
    all.iter()
        .filter(|r| !hit.contains(&(r.rule_type.clone(), r.payload.to_ascii_lowercase())))
        .cloned()
        .collect()
}

fn merge_all_rules(all: &[RuleRef], agg: &[RuleHitAgg]) -> Vec<AllRuleStat> {
    let by_key: HashMap<(String, String), &RuleHitAgg> = agg
        .iter()
        .map(|r| ((r.rule_type.clone(), r.payload.to_ascii_lowercase()), r))
        .collect();
    all.iter()
        .map(|r| {
            let found = by_key.get(&(r.rule_type.clone(), r.payload.to_ascii_lowercase()));
            AllRuleStat {
                rule_type: r.rule_type.clone(),
                payload: r.payload.clone(),
                target: r.target.clone(),
                count: found.map_or(0, |a| a.count),
                upload: found.map_or(0, |a| a.upload),
                download: found.map_or(0, |a| a.download),
                last_at_ms: found.map_or(0, |a| a.last_at_ms),
                recent_hosts: found.map_or_else(Vec::new, |a| a.recent_hosts.clone()),
                never_hit: found.is_none_or(|a| a.count == 0),
            }
        })
        .collect()
}

async fn fetch_all_rules(data_dir: &Path) -> Result<Vec<RuleRef>, String> {
    let (addr, secret) = controller_endpoint(data_dir)?;
    let (code, body) = tokio::time::timeout(
        Duration::from_secs(3),
        local_api_request(&addr, &secret, "GET", "/rules", None),
    )
    .await
    .map_err(|_| "查询代理引擎规则超时".to_string())??;
    if code >= 400 {
        return Err(format!("查询代理引擎规则失败（HTTP {code}）"));
    }
    let root: Value = serde_json::from_slice(&body).map_err(|e| format!("解析代理引擎规则失败：{e}"))?;
    Ok(parse_rules_json(&root))
}

/// 解析 `GET /rules` 回应（纯函数）。
pub fn parse_rules_json(root: &Value) -> Vec<RuleRef> {
    root.get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let rule_type = normalize_rule_type(item.get("type").and_then(Value::as_str)?);
                    Some(RuleRef {
                        rule_type,
                        payload: truncate_chars(
                            item.get("payload").and_then(Value::as_str).unwrap_or_default().trim(),
                            512,
                        ),
                        target: truncate_chars(
                            item.get("proxy").and_then(Value::as_str).unwrap_or_default().trim(),
                            256,
                        ),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 聚合统计 + 从未命中规则（引擎运行时查 `GET /rules` 全集；查不到时如实为 `None`）。
pub async fn hits_stats(data_dir: &Path) -> HitsStatsView {
    let mut view = hits_stats_sync(data_dir);
    if view.engine_running {
        if let Ok(all) = fetch_all_rules(data_dir).await {
            view.never_hit = Some(never_hit_rules(&all, &view.rules));
            view.all_rules = Some(merge_all_rules(&all, &view.rules));
        }
    }
    view
}

/// 远程回应字节预算：帧上限 `MAX_FRAME`（1MiB）减去信封余量。
/// 条数上限（rules 100 / names 各 50 / recent 500）本身挡不住长字符串撑爆帧，
/// 必须再按字节逐条累加截断。用 JSON 序列化长度估算条目成本：JSON 带字段名、
/// 引号与十进制数字，对同一结构的 postcard 编码是保守上界，JSON 不超预算则
/// 实际帧必然不超。
const HITS_WIRE_BUDGET: usize = nexus_wire::MAX_FRAME - 4096;

fn take_within_wire_budget<T: Serialize>(items: Vec<T>, budget: &mut usize) -> Vec<T> {
    let mut out = Vec::new();
    for item in items {
        let cost = serde_json::to_vec(&item).map(|bytes| bytes.len() + 1).unwrap_or(usize::MAX);
        if cost > *budget {
            break;
        }
        *budget -= cost;
        out.push(item);
    }
    out
}

/// 把线格式摘要截断到字节预算内：聚合（rules/names）最多占一半预算，
/// recent 至少留一半（新的在前逐条填充），聚合没用完的份额也归 recent，
/// 避免长字符串聚合把最近决策整段饿死（反之亦然）。
fn apply_hits_wire_budget(
    mut hits: nexus_wire::management::SubscriptionHits,
    budget: usize,
) -> nexus_wire::management::SubscriptionHits {
    let rules = std::mem::take(&mut hits.rules);
    let hosts = std::mem::take(&mut hits.hosts);
    let groups = std::mem::take(&mut hits.groups);
    let nodes = std::mem::take(&mut hits.nodes);
    let recent = std::mem::take(&mut hits.recent);
    let base = serde_json::to_vec(&hits).map(|bytes| bytes.len()).unwrap_or(1024);
    let remaining = budget.saturating_sub(base);
    let mut aggregate_budget = remaining / 2;
    hits.rules = take_within_wire_budget(rules, &mut aggregate_budget);
    hits.hosts = take_within_wire_budget(hosts, &mut aggregate_budget);
    hits.groups = take_within_wire_budget(groups, &mut aggregate_budget);
    hits.nodes = take_within_wire_budget(nodes, &mut aggregate_budget);
    let mut recent_budget = remaining / 2 + aggregate_budget;
    hits.recent = take_within_wire_budget(recent, &mut recent_budget);
    hits
}

/// 远程管理（R190）用的线格式摘要：聚合截断到帧上限内，最近决策按 `limit`（上限 500），
/// 且整体按字节预算截断，保证不超 `MAX_FRAME`。
pub fn subscription_hits_wire(
    data_dir: &Path,
    limit: u32,
) -> nexus_wire::management::SubscriptionHits {
    use nexus_wire::management::{SubscriptionFlow, SubscriptionHits, SubscriptionNameHits, SubscriptionRuleHits};
    let view = hits_stats_sync(data_dir);
    let recent = hits_recent(data_dir, (limit as usize).min(500)).recent;
    let names = |items: &[NameHitAgg]| -> Vec<SubscriptionNameHits> {
        items
            .iter()
            .take(50)
            .map(|n| SubscriptionNameHits {
                name: n.name.clone(),
                count: n.count,
                upload: n.upload,
                download: n.download,
                last_at_ms: n.last_at_ms,
            })
            .collect()
    };
    let hits = SubscriptionHits {
        engine_enabled: view.engine_enabled,
        engine_running: view.engine_running,
        recording: view.recording,
        total: view.total,
        direct: view.direct,
        proxy: view.proxy,
        reject: view.reject,
        upload: view.upload,
        download: view.download,
        rules: view
            .rules
            .iter()
            .take(100)
            .map(|r| SubscriptionRuleHits {
                rule_type: r.rule_type.clone(),
                payload: r.payload.clone(),
                count: r.count,
                upload: r.upload,
                download: r.download,
                last_at_ms: r.last_at_ms,
                recent_hosts: r.recent_hosts.clone(),
            })
            .collect(),
        hosts: names(&view.hosts),
        groups: names(&view.groups),
        nodes: names(&view.nodes),
        recent: recent
            .into_iter()
            .map(|d| SubscriptionFlow {
                at_ms: d.at_ms,
                host: d.host,
                port: d.port,
                network: d.network,
                rule_type: d.rule_type,
                rule_payload: d.rule_payload,
                chain: d.chain,
                upload: d.upload,
                download: d.download,
                closed: d.closed,
            })
            .collect(),
    };
    apply_hits_wire_budget(hits, HITS_WIRE_BUDGET)
}

// ---- 域名测试（本地规则匹配器） ----

/// 运行配置里解析出的一条规则。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRule {
    pub raw: String,
    pub rule_type: String,
    pub payload: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedRule {
    pub rule_type: String,
    pub payload: String,
    pub target: String,
    pub raw: String,
}

/// 域名测试结果。`approximate` 为真表示命中前跳过了无法本地判定的规则，
/// 实际结果可能与引擎不一致；`skipped` 列出被跳过的规则原文。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainTestResult {
    pub target: String,
    pub host: String,
    pub port: Option<u16>,
    pub matched: Option<MatchedRule>,
    pub approximate: bool,
    pub skipped: Vec<String>,
    pub engine_running: bool,
    /// 命中策略组顺着当前选择走到的链（引擎未运行或查不到时为空，不编造）。
    pub chain: Vec<String>,
    pub current_node: Option<String>,
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let text = raw.trim();
    if text.len() >= 2 && text.starts_with('\'') && text.ends_with('\'') {
        return text[1..text.len() - 1].replace("''", "'");
    }
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        return text[1..text.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\");
    }
    // 未加引号时去掉行内注释（` #` 之后）。
    match text.find(" #") {
        Some(idx) => text[..idx].trim().to_string(),
        None => text.to_string(),
    }
}

fn parse_rule_text(raw: &str) -> Option<ParsedRule> {
    let text = unquote_yaml_scalar(raw);
    if text.is_empty() {
        return None;
    }
    let parts: Vec<&str> = text.split(',').map(str::trim).collect();
    let rule_type = normalize_rule_type(parts.first()?);
    if rule_type.is_empty() {
        return None;
    }
    let (payload, target) = if rule_type == "MATCH" {
        (String::new(), parts.get(1).copied().unwrap_or_default())
    } else {
        (
            parts.get(1).copied().unwrap_or_default().to_string(),
            parts.get(2).copied().unwrap_or_default(),
        )
    };
    let target = target.to_string();
    Some(ParsedRule {
        raw: text,
        rule_type,
        payload,
        target,
    })
}

/// 解析清洗后运行配置 YAML 的 `rules` 段（纯函数；只认顶层 `rules:` 的序列与内联流式写法）。
pub fn parse_rules_yaml(yaml: &str) -> Vec<ParsedRule> {
    let mut rules = Vec::new();
    let mut in_rules = false;
    for line in yaml.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented && !trimmed.starts_with('-') {
            // 顶层 key
            let key = trimmed.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
            if key == "rules" {
                let after = trimmed.split_once(':').map(|(_, v)| v.trim()).unwrap_or_default();
                if let Some(inner) = after.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    for item in split_flow_items(inner) {
                        if let Some(rule) = parse_rule_text(&item) {
                            rules.push(rule);
                        }
                    }
                    in_rules = false;
                } else {
                    in_rules = true;
                }
            } else {
                in_rules = false;
            }
            continue;
        }
        if in_rules {
            if let Some(item) = trimmed.strip_prefix('-') {
                if item.is_empty() || item.starts_with(' ') || item.starts_with('\t') {
                    if let Some(rule) = parse_rule_text(item.trim()) {
                        rules.push(rule);
                    }
                }
            }
        }
    }
    rules
}

fn split_flow_items(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in inner.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            None if ch == ',' => {
                items.push(std::mem::take(&mut current));
            }
            None => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        items.push(current);
    }
    items
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((addr, prefix)) = cidr.trim().split_once('/') else {
        return cidr.trim().parse::<IpAddr>().is_ok_and(|a| a == ip);
    };
    let Ok(network) = addr.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.trim().parse::<u32>() else {
        return false;
    };
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn dst_port_matches(payload: &str, port: u16) -> bool {
    payload.split('/').any(|part| {
        let part = part.trim();
        match part.split_once('-') {
            Some((lo, hi)) => {
                let lo = lo.trim().parse::<u16>().unwrap_or(0);
                let hi = hi.trim().parse::<u16>().unwrap_or(0);
                lo <= port && port <= hi
            }
            None => part.parse::<u16>().is_ok_and(|p| p == port),
        }
    })
}

/// 规则是否带 `no-resolve` 选项（Clash 语法：`IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`，
/// 选项在目标策略之后；`parse_rule_text` 只保留原文，故从 raw 解析）。
fn rule_has_no_resolve(rule: &ParsedRule) -> bool {
    rule.raw
        .split(',')
        .skip(3)
        .any(|part| part.trim().eq_ignore_ascii_case("no-resolve"))
}

/// 本地规则匹配（纯函数）：顺序匹配可本地判定的子集，无法判定的标注跳过并继续向后。
pub fn match_rules(
    rules: &[ParsedRule],
    host: &str,
    port: Option<u16>,
) -> (Option<ParsedRule>, Vec<String>) {
    let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let ip = host_lower.parse::<IpAddr>().ok();
    let mut skipped = Vec::new();
    for rule in rules {
        let payload = rule.payload.trim();
        let payload_lower = payload.to_ascii_lowercase();
        let matched = match rule.rule_type.as_str() {
            "DOMAIN" => ip.is_none() && host_lower == payload_lower.trim_end_matches('.'),
            "DOMAIN-SUFFIX" => {
                let suffix = payload_lower.trim_start_matches('.').trim_end_matches('.');
                ip.is_none()
                    && (host_lower == suffix
                        || host_lower.strip_suffix(suffix).is_some_and(|p| p.ends_with('.')))
            }
            "DOMAIN-KEYWORD" => !payload_lower.is_empty() && host_lower.contains(&payload_lower),
            "IP-CIDR" | "IP-CIDR6" => match ip {
                Some(addr) => ip_in_cidr(addr, payload),
                // 域名输入 + 无 no-resolve：引擎会先解析域名再比 CIDR，本地无法判定，
                // 跳过并标近似；带 no-resolve 时引擎不解析、域名确定不命中。
                None if rule_has_no_resolve(rule) => false,
                None => {
                    skipped.push(rule.raw.clone());
                    continue;
                }
            },
            "DST-PORT" => match port {
                Some(p) => dst_port_matches(payload, p),
                None => {
                    skipped.push(rule.raw.clone());
                    continue;
                }
            },
            "MATCH" => true,
            // GEOIP / GEOSITE / RULE-SET / PROCESS-NAME / DOMAIN-REGEX / AND / OR / NOT 等
            // 需要引擎内部数据（地理库、规则集、进程归属），本地无法判定。
            _ => {
                skipped.push(rule.raw.clone());
                continue;
            }
        };
        if matched {
            return (Some(rule.clone()), skipped);
        }
    }
    (None, skipped)
}

/// 解析域名测试输入：域名或 IP，可带 `:端口`，也接受粘贴的 URL（只取 host）。
pub fn parse_test_target(input: &str) -> Result<(String, Option<u16>), String> {
    let mut text = input.trim().to_string();
    if let Some(idx) = text.find("://") {
        text = text[idx + 3..].to_string();
    }
    if let Some(idx) = text.find(['/', '?', '#']) {
        text.truncate(idx);
    }
    if let Some(idx) = text.rfind('@') {
        text = text[idx + 1..].to_string();
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("IPv6 地址应写成 [地址] 或 [地址]:端口".into());
        };
        let host = rest[..end].to_string();
        let port = match rest[end + 1..].strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().map_err(|_| "端口应为 0–65535 的数字".to_string())?),
            None if rest[end + 1..].is_empty() => None,
            None => return Err("地址格式不对，应为域名、IP 或 主机:端口".into()),
        };
        (host, port)
    } else if text.matches(':').count() == 1 {
        let (host, port) = text.split_once(':').unwrap();
        (
            host.to_string(),
            Some(port.parse::<u16>().map_err(|_| "端口应为 0–65535 的数字".to_string())?),
        )
    } else {
        (text, None)
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("请输入域名或 IP（可带 :端口）".into());
    }
    Ok((host, port))
}

/// 从 `GET /proxies` 回应顺着策略组当前选择走到节点（纯函数）。
pub fn resolve_target_chain(root: &Value, target: &str) -> Vec<String> {
    let mut chain = vec![target.to_string()];
    let Some(proxies) = root.get("proxies").and_then(Value::as_object) else {
        return chain;
    };
    for _ in 0..MAX_ROUTE_DEPTH {
        let current = chain.last().cloned().unwrap_or_default();
        let Some(item) = proxies.get(&current) else { break };
        if !is_group(item) {
            break;
        }
        let Some(next) = item.get("now").and_then(Value::as_str).filter(|n| !n.is_empty()) else {
            break;
        };
        if chain.iter().any(|seen| seen == next) {
            break;
        }
        chain.push(next.to_string());
    }
    chain
}

/// 域名测试：本地匹配运行配置规则，命中策略组后经 `/proxies` 解析当前节点。
/// 注意：运行配置含控制器 secret，这里只解析 rules 段，绝不把配置内容带出。
pub async fn test_domain(data_dir: &Path, target: &str) -> Result<DomainTestResult, String> {
    let (host, port) = parse_test_target(target)?;
    let dir = engine_dir(data_dir);
    // 引擎运行时以实际运行配置为准；未运行时用最新缓存订阅清洗后的规则（避免旧 runtime.yaml 过期）。
    let yaml = if status(data_dir).running {
        std::fs::read_to_string(dir.join(RUNTIME_YAML_FILE))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let yaml = if !yaml.is_empty() {
        yaml
    } else if let Ok(raw) = std::fs::read_to_string(dir.join(RAW_SUB_FILE)) {
        // 引擎还没跑过：对缓存订阅做同样的安全清洗后解析 rules（不落盘）。
        sanitize_clash_subscription(
            &raw,
            &SanitizeOptions {
                socks_port: 17891,
                controller_port: 19091,
                controller_secret: "0123456789abcdef0123456789abcdef".into(),
                allow_ipv6: false,
            },
        )?
        .sanitized_yaml
    } else {
        return Err("尚未导入订阅，无法做域名测试；请先导入 Clash/Mihomo 订阅".into());
    };
    let rules = parse_rules_yaml(&yaml);
    if rules.is_empty() {
        return Err("当前订阅没有可解析的 rules 规则，无法做域名测试".into());
    }
    let (matched, skipped) = match_rules(&rules, &host, port);
    let st = status(data_dir);
    let mut chain = Vec::new();
    let mut current_node = None;
    if let (true, Some(rule)) = (st.running, &matched) {
        if let Ok((addr, secret)) = controller_endpoint(data_dir) {
            let fetched = tokio::time::timeout(
                Duration::from_secs(3),
                local_api_request(&addr, &secret, "GET", "/proxies", None),
            )
            .await;
            if let Ok(Ok((code, body))) = fetched {
                if code < 400 {
                    if let Ok(root) = serde_json::from_slice::<Value>(&body) {
                        chain = resolve_target_chain(&root, &rule.target);
                        current_node = chain.last().cloned();
                    }
                }
            }
        }
    }
    Ok(DomainTestResult {
        target: target.trim().to_string(),
        host,
        port,
        approximate: !skipped.is_empty(),
        skipped,
        matched: matched.map(|r| MatchedRule {
            rule_type: r.rule_type,
            payload: r.payload,
            target: r.target,
            raw: r.raw,
        }),
        engine_running: st.running,
        chain,
        current_node,
    })
}

// ---- supervisor 伴随轮询 ----

/// 伴随轮询任务：引擎运行时每 1s 差分 `GET /connections` 入 store。
/// 记录关闭时跳过（重新开启后先建基线，不补记关闭期间已存在的连接）；
/// 轮询失败静默退避（最长 30s），绝不影响引擎主流程。
async fn run_hits_poller(data_dir: PathBuf, controller_addr: String, secret: String) {
    let mut prev: Option<HashMap<String, FlowDecision>> = None;
    let mut was_recording: Option<bool> = None;
    let mut baseline_pending = false;
    let mut backoff = HITS_POLL_INTERVAL;
    loop {
        tokio::time::sleep(backoff).await;
        let recording = hits_recording(&data_dir);
        match (was_recording, recording) {
            (Some(true), false) => {
                // 刚关闭：收尾打开中的记录，之后不再采集。
                with_hits_store(&data_dir, |store| store.finalize_open());
                prev = None;
            }
            (Some(false), true) => baseline_pending = true,
            _ => {}
        }
        was_recording = Some(recording);
        if !recording {
            backoff = HITS_POLL_INTERVAL;
            continue;
        }
        let fetched = tokio::time::timeout(
            HITS_POLL_TIMEOUT,
            local_api_request(&controller_addr, &secret, "GET", "/connections", None),
        )
        .await;
        let root = match fetched {
            Ok(Ok((code, body))) if code < 400 => match serde_json::from_slice::<Value>(&body) {
                Ok(root) => root,
                Err(_) => {
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            },
            _ => {
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff = HITS_POLL_INTERVAL;
        let (current, diff) = diff_connections(prev.as_ref().unwrap_or(&HashMap::new()), &root, now_ms());
        prev = Some(current);
        if baseline_pending {
            baseline_pending = false;
            continue;
        }
        let store = hits_store(&data_dir);
        let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
        sync_hits_store(&data_dir, &mut guard);
        if !guard.recording {
            continue;
        }
        guard.apply_diff(diff);
        if guard.dirty && now_ms().saturating_sub(guard.last_persist_ms) >= HITS_PERSIST_INTERVAL_MS {
            let _ = persist_hits(&data_dir, &mut guard);
        }
    }
}

fn stop_hits_poller(
    poller: &mut Option<(u64, tokio::task::JoinHandle<()>)>,
    data_dir: &Path,
) {
    if let Some((_, handle)) = poller.take() {
        handle.abort();
        // 引擎停止：打开中的记录以最后一次采样收尾并落盘。
        let store = hits_store(data_dir);
        let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
        sync_hits_store(data_dir, &mut guard);
        guard.finalize_open();
        if guard.dirty {
            let _ = persist_hits(data_dir, &mut guard);
        }
    }
}

/// 随 daemon 运行的本地代理引擎监督循环。
pub async fn run_supervisor(
    data_dir: PathBuf,
    ctl_tx: mpsc::Sender<CtlCall>,
    mut stop: oneshot::Receiver<()>,
) {
    let notify = notifier_for(&data_dir);
    let mut managed: Option<ManagedChild> = None;
    let mut last_generation: Option<u64> = None;
    let mut active_ports: Option<(u16, u16)> = None;
    const MAX_CONSECUTIVE_CRASHES: u32 = 5;
    let mut restart_count: u32 = 0;
    let mut consecutive_crashes: u32 = 0;
    let mut backoff_secs: u64 = 1;
    let mut retry_after: Option<tokio::time::Instant> = None;
    // R190：命中采集伴随任务，随引擎子进程启停（键为子进程启动时间）。
    let mut hits_poller: Option<(u64, tokio::task::JoinHandle<()>)> = None;

    loop {
        let cfg = load_config(&data_dir).unwrap_or_default();
        if !cfg.enabled {
            stop_hits_poller(&mut hits_poller, &data_dir);
            if let Some(child) = managed.take() {
                stop_child(child).await;
            }
            if active_ports.take().is_some() || last_generation.is_some_and(|g| g != cfg.generation) {
                let _ = set_daemon_default_outbound(&ctl_tx, Outbound::Direct).await;
            }
            let _ = std::fs::remove_file(engine_dir(&data_dir).join(SECRET_FILE));
            let bin = discover_binary(&data_dir, cfg.binary_path.as_deref());
            save_runtime_state(
                &data_dir,
                &EngineRuntimeState {
                    state: "stopped".into(),
                    pid: None,
                    socks_addr: None,
                    controller_addr: None,
                    started_at_ms: None,
                    restart_count: 0,
                    generation: cfg.generation,
                    last_error: None,
                    binary_found: bin.is_some(),
                    binary_path: bin.map(|p| p.display().to_string()),
                },
            );
            last_generation = Some(cfg.generation);
            restart_count = 0;
            consecutive_crashes = 0;
            backoff_secs = 1;
            retry_after = None;
        } else {
            // 只要用户启用了本地代理引擎，就锁定回环 SOCKS5 端口并确保默认出站指向它（fail-closed）。
            let (socks_port, controller_port) = match active_ports {
                Some(ports) => ports,
                None => match allocate_loopback_ports() {
                    Ok(ports) => {
                        active_ports = Some(ports);
                        ports
                    }
                    Err(e) => {
                        save_runtime_state(
                            &data_dir,
                            &EngineRuntimeState {
                                state: "error".into(),
                                last_error: Some(e),
                                generation: cfg.generation,
                                restart_count,
                                ..Default::default()
                            },
                        );
                        tokio::select! {
                            _ = &mut stop => break,
                            _ = notify.notified() => continue,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                        }
                    }
                },
            };
            let socks_addr = format!("127.0.0.1:{socks_port}");
            let controller_addr = format!("127.0.0.1:{controller_port}");
            let _ = set_daemon_default_outbound(&ctl_tx, Outbound::Socks5(socks_addr.clone())).await;

            // 先检查已有子进程是否已经退出。
            if let Some(ref mut m) = managed {
                if let Ok(Some(exit)) = m.child.try_wait() {
                    let exited_msg = format!(
                        "代理引擎异常退出（状态：{exit}），{} 秒后自动重启；重启期间默认出站保持阻断（fail-closed）",
                        backoff_secs
                    );
                    eprintln!("nexus proxy-engine: {exited_msg}");
                    managed = None;
                    restart_count = restart_count.saturating_add(1);
                    consecutive_crashes = consecutive_crashes.saturating_add(1);
                    let exhausted = consecutive_crashes >= MAX_CONSECUTIVE_CRASHES;
                    let crash_msg = if exhausted {
                        format!(
                            "本地代理引擎已连续异常退出 {MAX_CONSECUTIVE_CRASHES} 次，已暂停自动重启（默认出站保持阻断以防泄露）。下一步：检查或更换 Clash 订阅后重新导入，或停用引擎回落直连。"
                        )
                    } else {
                        exited_msg
                    };
                    retry_after = if exhausted {
                        None
                    } else {
                        Some(tokio::time::Instant::now() + Duration::from_secs(backoff_secs))
                    };
                    backoff_secs = (backoff_secs * 2).min(15);
                    save_runtime_state(
                        &data_dir,
                        &EngineRuntimeState {
                            state: if exhausted { "error".into() } else { "restarting".into() },
                            pid: None,
                            socks_addr: Some(socks_addr.clone()),
                            controller_addr: Some(controller_addr.clone()),
                            started_at_ms: None,
                            restart_count,
                            generation: cfg.generation,
                            last_error: Some(crash_msg),
                            binary_found: true,
                            binary_path: discover_binary(&data_dir, cfg.binary_path.as_deref())
                                .map(|p| p.display().to_string()),
                        },
                    );
                }
            }

            let config_changed = last_generation != Some(cfg.generation);
            if config_changed {
                consecutive_crashes = 0;
                backoff_secs = 1;
            }
            let ready_to_spawn = managed.is_none()
                && (config_changed || consecutive_crashes < MAX_CONSECUTIVE_CRASHES)
                && retry_after.is_none_or(|deadline| tokio::time::Instant::now() >= deadline || config_changed);

            if let Some(ref mut m) = managed {
                if config_changed {
                    match write_runtime_config(&data_dir, &cfg, socks_port, controller_port, &m.secret) {
                        Ok(runtime_yaml) => {
                            let reloaded = reload_running_config(&controller_addr, &m.secret, &runtime_yaml).await;
                            if reloaded.is_ok() {
                                last_generation = Some(cfg.generation);
                                save_runtime_state(
                                    &data_dir,
                                    &EngineRuntimeState {
                                        state: "running".into(),
                                        pid: m.child.id(),
                                        socks_addr: Some(socks_addr.clone()),
                                        controller_addr: Some(controller_addr.clone()),
                                        started_at_ms: Some(m.started_at_ms),
                                        restart_count,
                                        generation: cfg.generation,
                                        last_error: None,
                                        binary_found: true,
                                        binary_path: Some(m.binary.display().to_string()),
                                    },
                                );
                            } else {
                                // 热重载失败时改为干净重启子进程。
                                let old = managed.take().unwrap();
                                stop_child(old).await;
                                retry_after = None;
                                continue;
                            }
                        }
                        Err(e) => {
                            last_generation = Some(cfg.generation);
                            save_runtime_state(
                                &data_dir,
                                &EngineRuntimeState {
                                    state: "running".into(),
                                    pid: m.child.id(),
                                    socks_addr: Some(socks_addr.clone()),
                                    controller_addr: Some(controller_addr.clone()),
                                    started_at_ms: Some(m.started_at_ms),
                                    restart_count,
                                    generation: cfg.generation,
                                    last_error: Some(format!("新订阅应用失败，保留旧配置运行：{e}")),
                                    binary_found: true,
                                    binary_path: Some(m.binary.display().to_string()),
                                },
                            );
                        }
                    }
                }
            } else if ready_to_spawn {
                retry_after = None;
                match spawn_engine(&data_dir, &cfg, socks_port, controller_port, restart_count).await {
                    Ok(m) => {
                        backoff_secs = 1;
                        last_generation = Some(cfg.generation);
                        save_runtime_state(
                            &data_dir,
                            &EngineRuntimeState {
                                state: "running".into(),
                                pid: m.child.id(),
                                socks_addr: Some(socks_addr.clone()),
                                controller_addr: Some(controller_addr.clone()),
                                started_at_ms: Some(m.started_at_ms),
                                restart_count,
                                generation: cfg.generation,
                                last_error: None,
                                binary_found: true,
                                binary_path: Some(m.binary.display().to_string()),
                            },
                        );
                        managed = Some(m);
                    }
                    Err(e) => {
                        eprintln!("nexus proxy-engine: 启动失败：{e}");
                        restart_count = restart_count.saturating_add(1);
                        consecutive_crashes = consecutive_crashes.saturating_add(1);
                        let exhausted = consecutive_crashes >= MAX_CONSECUTIVE_CRASHES;
                        let err_text = if exhausted {
                            format!("{e}（已连续失败 {MAX_CONSECUTIVE_CRASHES} 次，暂停自动重试；更新订阅后将自动重新尝试）")
                        } else {
                            e
                        };
                        retry_after = if exhausted {
                            None
                        } else {
                            Some(tokio::time::Instant::now() + Duration::from_secs(backoff_secs))
                        };
                        backoff_secs = (backoff_secs * 2).min(15);
                        last_generation = Some(cfg.generation);
                        let bin = discover_binary(&data_dir, cfg.binary_path.as_deref());
                        save_runtime_state(
                            &data_dir,
                            &EngineRuntimeState {
                                state: "error".into(),
                                pid: None,
                                socks_addr: Some(socks_addr.clone()),
                                controller_addr: Some(controller_addr.clone()),
                                started_at_ms: None,
                                restart_count,
                                generation: cfg.generation,
                                last_error: Some(err_text),
                                binary_found: bin.is_some(),
                                binary_path: bin.map(|p| p.display().to_string()),
                            },
                        );
                    }
                }
            }
        }

        // R190：命中采集伴随任务与引擎子进程同生共死；子进程重启（新 secret）时换新任务。
        match &managed {
            Some(m) if hits_poller.as_ref().is_none_or(|(started, _)| *started != m.started_at_ms) => {
                stop_hits_poller(&mut hits_poller, &data_dir);
                if let Some(addr) = load_runtime_state(&data_dir).controller_addr {
                    let handle = tokio::spawn(run_hits_poller(
                        data_dir.clone(),
                        addr,
                        m.secret.clone(),
                    ));
                    hits_poller = Some((m.started_at_ms, handle));
                }
            }
            None => stop_hits_poller(&mut hits_poller, &data_dir),
            _ => {}
        }

        tokio::select! {
            _ = &mut stop => break,
            _ = notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
    }

    stop_hits_poller(&mut hits_poller, &data_dir);
    if let Some(child) = managed.take() {
        stop_child(child).await;
    }
    let _ = std::fs::remove_file(engine_dir(&data_dir).join(SECRET_FILE));
    let mut rt = load_runtime_state(&data_dir);
    rt.state = "stopped".into();
    rt.pid = None;
    save_runtime_state(&data_dir, &rt);
}

struct ManagedChild {
    child: Child,
    binary: PathBuf,
    secret: String,
    started_at_ms: u64,
}

async fn stop_child(mut managed: ManagedChild) {
    let _ = managed.child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(2), managed.child.wait()).await;
}

async fn spawn_engine(
    data_dir: &Path,
    cfg: &EngineConfig,
    socks_port: u16,
    controller_port: u16,
    restart_count: u32,
) -> Result<ManagedChild, String> {
    let binary = discover_binary(data_dir, cfg.binary_path.as_deref())
        .ok_or_else(|| "未找到可用的本地代理引擎二进制（clash-rs / libclashrs.so）".to_string())?;
    let secret = random_secret()?;
    let runtime_yaml = write_runtime_config(data_dir, cfg, socks_port, controller_port, &secret)?;
    let dir = engine_dir(data_dir);
    atomic_write_private(&dir.join(SECRET_FILE), secret.as_bytes())?;

    let socks_addr = format!("127.0.0.1:{socks_port}");
    let controller_addr = format!("127.0.0.1:{controller_port}");
    save_runtime_state(
        data_dir,
        &EngineRuntimeState {
            state: "starting".into(),
            pid: None,
            socks_addr: Some(socks_addr.clone()),
            controller_addr: Some(controller_addr.clone()),
            started_at_ms: None,
            restart_count,
            generation: cfg.generation,
            last_error: None,
            binary_found: true,
            binary_path: Some(binary.display().to_string()),
        },
    );

    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(LOG_FILE))
        .map_err(|e| format!("打开代理引擎日志失败：{e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("复制日志文件描述符失败：{e}"))?;

    let mut cmd = Command::new(&binary);
    cmd.arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(&runtime_yaml)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动本地代理引擎 {}：{e}", binary.display()))?;

    // 等待 SOCKS5 与控制端口就绪（最长 8 秒）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(Some(exit)) = child.try_wait() {
            let tail = read_engine_log_tail(data_dir, 32);
            return Err(diagnose_engine_exit(&exit.to_string(), &tail));
        }
        let socks_ready = TcpStream::connect(&socks_addr).await.is_ok();
        let api_ready = local_api_request(&controller_addr, &secret, "GET", "/version", None)
            .await
            .is_ok_and(|(code, _)| code < 400);
        if socks_ready && api_ready {
            return Ok(ManagedChild {
                child,
                binary,
                secret,
                started_at_ms: now_ms(),
            });
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err("本地代理引擎启动超时（SOCKS5 或控制端口未就绪）".into());
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

fn write_runtime_config(
    data_dir: &Path,
    cfg: &EngineConfig,
    socks_port: u16,
    controller_port: u16,
    secret: &str,
) -> Result<PathBuf, String> {
    let dir = engine_dir(data_dir);
    let raw = std::fs::read_to_string(dir.join(RAW_SUB_FILE))
        .map_err(|_| "缺少缓存订阅文件 subscription.raw.yaml".to_string())?;
    let report = sanitize_clash_subscription(
        &raw,
        &SanitizeOptions {
            socks_port,
            controller_port,
            controller_secret: secret.to_string(),
            allow_ipv6: cfg.allow_ipv6,
        },
    )?;
    let path = dir.join(RUNTIME_YAML_FILE);
    atomic_write_private(&path, report.sanitized_yaml.as_bytes())?;
    Ok(path)
}

async fn reload_running_config(
    controller_addr: &str,
    secret: &str,
    runtime_yaml: &Path,
) -> Result<(), String> {
    let payload = serde_json::to_vec(&json!({ "path": runtime_yaml.display().to_string() }))
        .map_err(|e| e.to_string())?;
    let (code, _) =
        local_api_request(controller_addr, secret, "PUT", "/configs?force=true", Some(&payload))
            .await?;
    if code < 400 {
        Ok(())
    } else {
        Err(format!("热重载返回 HTTP {code}"))
    }
}

async fn set_daemon_default_outbound(
    ctl_tx: &mpsc::Sender<CtlCall>,
    outbound: Outbound,
) -> Result<(), String> {
    let (resp_tx, mut resp_rx) = mpsc::channel(4);
    let (_in_tx, in_rx) = mpsc::channel(1);
    ctl_tx
        .send((
            CtlRequest::RouteDefaultSet { outbound },
            None,
            CtlServer {
                tx: resp_tx,
                rx: in_rx,
            },
        ))
        .await
        .map_err(|_| "无法通知本机 daemon 更新默认出站".to_string())?;
    match resp_rx.recv().await {
        Some(CtlResponse::DefaultOutbound(_)) => Ok(()),
        Some(CtlResponse::Error(e)) => Err(e.message),
        _ => Err("daemon 未回应默认出站更新".into()),
    }
}

fn allocate_loopback_ports() -> Result<(u16, u16), String> {
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("无法分配本地 SOCKS5 端口：{e}"))?;
    let p1 = l1.local_addr().map_err(|e| e.to_string())?.port();
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("无法分配本地控制端口：{e}"))?;
    let p2 = l2.local_addr().map_err(|e| e.to_string())?.port();
    drop(l1);
    drop(l2);
    Ok((p1, p2))
}

fn random_secret() -> Result<String, String> {
    let mut buf = [0u8; 24];
    getrandom::fill(&mut buf).map_err(|e| format!("生成控制 secret 失败：{e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn controller_endpoint(data_dir: &Path) -> Result<(String, String), String> {
    let rt = load_runtime_state(data_dir);
    if rt.state != "running" || !rt.pid.is_some_and(is_pid_alive) {
        return Err("本地代理引擎当前未处于运行状态".into());
    }
    let addr = rt
        .controller_addr
        .ok_or_else(|| "本地代理引擎缺少控制接口地址".to_string())?;
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|_| "本地代理引擎控制地址不合法".to_string())?;
    if parsed.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err("拒绝连接非本机回环控制地址".into());
    }
    let secret = std::fs::read_to_string(engine_dir(data_dir).join(SECRET_FILE))
        .map_err(|_| "无法读取本地代理引擎控制凭证".to_string())?
        .trim()
        .to_string();
    if secret.is_empty() {
        return Err("本地代理引擎控制凭证为空".into());
    }
    Ok((addr, secret))
}

fn validate_http_url(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| "请输入合法的 http:// 或 https:// 地址".to_string())?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("仅允许 http:// 或 https:// 地址".into());
    }
    Ok(())
}

async fn local_api_request(
    addr: &str,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, addr)
        .header(AUTHORIZATION, format!("Bearer {secret}"))
        .header("connection", "close");
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let payload = body.map(Bytes::copy_from_slice).unwrap_or_default();
    let req = builder
        .body(Full::new(payload))
        .map_err(|e| format!("构造本地控制请求失败：{e}"))?;

    tokio::time::timeout(API_TIMEOUT, async {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("无法连接本地代理引擎控制端口：{e}"))?;
        let (status, _, bytes) = exchange_http1(stream, req, 2 * 1024 * 1024).await?;
        Ok((status, bytes))
    })
    .await
    .map_err(|_| "本地代理引擎控制请求超时".to_string())?
}

async fn fetch_url(initial: &str, user_agent: &str) -> Result<Vec<u8>, String> {
    let initial_url = Url::parse(initial).map_err(|_| "订阅地址不合法".to_string())?;
    let mut current = initial_url.clone();
    for _ in 0..=MAX_REDIRECTS {
        if !matches!(current.scheme(), "http" | "https") {
            return Err("订阅地址仅支持 http:// 或 https://".into());
        }
        let host = match current.host().ok_or_else(|| "订阅地址缺少主机名".to_string())? {
            url::Host::Ipv6(ip) => ip.to_string(),
            other => other.to_string(),
        };
        let port = current
            .port_or_known_default()
            .ok_or_else(|| "订阅地址端口无效".to_string())?;
        let mut target = current.path().to_string();
        if target.is_empty() {
            target.push('/');
        }
        if let Some(q) = current.query() {
            target.push('?');
            target.push_str(q);
        }
        let req = Request::builder()
            .method("GET")
            .uri(target)
            .header(HOST, &current[Position::BeforeHost..Position::AfterPort])
            .header(USER_AGENT, if current.origin() == initial_url.origin() {
                user_agent
            } else {
                DEFAULT_SUBSCRIPTION_UA
            })
            .header("accept-encoding", "gzip, identity")
            .header("connection", "close")
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("构造订阅请求失败：{e}"))?;

        let proxy = nexus_fabric_iroh::egress_proxy::global().map_err(|e| e.to_string())?;
        let budget = nexus_fabric_iroh::egress_proxy::request_timeout(proxy.as_ref(), FETCH_TIMEOUT);
        let (status, headers, body) = tokio::time::timeout(budget, async {
            let stream = nexus_fabric_iroh::egress_proxy::connect(proxy.as_ref(), &host, port)
                .await
                .map_err(|e| format!("连接订阅服务器失败：{e}"))?;
            if current.scheme() == "http" {
                exchange_http1(stream, req, MAX_SUBSCRIPTION_BYTES).await
            } else {
                let tls = webpki_tls_config()?;
                let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                    .map_err(|_| "订阅服务器主机名无效".to_string())?;
                let tls_stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
                    .connect(server_name, stream)
                    .await
                    .map_err(|e| format!("订阅 HTTPS 握手失败：{e}"))?;
                exchange_http1(tls_stream, req, MAX_SUBSCRIPTION_BYTES).await
            }
        })
        .await
        .map_err(|_| "拉取订阅超时".to_string())??;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = headers.get("location") else {
                return Err(format!("订阅重定向缺少 Location（HTTP {status}）"));
            };
            current = current
                .join(loc)
                .map_err(|_| "订阅重定向地址无效".to_string())?;
            continue;
        }
        if status == 403 {
            return Err("拉取订阅失败（HTTP 403）：服务器拒绝请求。请检查订阅有效性、网络出口及服务商支持的订阅 User-Agent".into());
        }
        if status >= 400 {
            return Err(format!("拉取订阅失败（HTTP {status}）"));
        }
        let is_gzip = headers
            .get("content-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
        if is_gzip {
            let mut decoder = GzDecoder::new(&body[..]);
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((MAX_SUBSCRIPTION_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("解压 gzip 订阅失败：{e}"))?;
            if out.len() > MAX_SUBSCRIPTION_BYTES {
                return Err("解压后的订阅内容超过大小上限".into());
            }
            return Ok(out);
        }
        return Ok(body);
    }
    Err("订阅重定向次数过多".into())
}

pub(crate) fn webpki_tls_config() -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("初始化 TLS 配置失败：{e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

pub(crate) async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    request: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), String> {
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("HTTP 握手失败：{e}"))?;
    tokio::spawn(conn);
    let resp = sender
        .send_request(request)
        .await
        .map_err(|e| format!("发送 HTTP 请求失败：{e}"))?;
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for key in [LOCATION, CONTENT_ENCODING, CONTENT_TYPE] {
        if let Some(val) = resp.headers().get(&key).and_then(|v| v.to_str().ok()) {
            headers.insert(key.as_str().to_string(), val.to_string());
        }
    }
    let collected = Limited::new(resp.into_body(), max_bytes)
        .collect()
        .await
        .map_err(|e| format!("读取 HTTP 响应体失败（可能超过大小上限）：{e}"))?;
    Ok((status, headers, collected.to_bytes().to_vec()))
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // FP-R187-01：从 /proxies、/rules 找出当前实际走的节点
    #[test]
    fn current_route_follows_the_main_group_to_a_node() {
        // covers: R187
        // clash-rs 的 GLOBAL.all：DIRECT、REJECT、节点、再按订阅顺序列策略组。
        let root = json!({ "proxies": {
            "GLOBAL": { "type": "Selector", "now": "DIRECT", "all": ["DIRECT", "REJECT", "香港 01", "日本 02", "节点选择", "自动选择", "Telegram", "漏网之鱼", "广告拦截"] },
            "节点选择": { "type": "Selector", "now": "自动选择", "all": ["自动选择", "香港 01", "日本 02", "DIRECT"] },
            "自动选择": { "type": "URLTest", "now": "香港 01", "all": ["香港 01", "日本 02"] },
            "Telegram": { "type": "Selector", "now": "节点选择", "all": ["节点选择", "DIRECT"] },
            "漏网之鱼": { "type": "Selector", "now": "节点选择", "all": ["节点选择", "DIRECT"] },
            "广告拦截": { "type": "Selector", "now": "REJECT", "all": ["REJECT", "DIRECT"] },
            "香港 01": { "type": "Shadowsocks", "history": [{ "delay": 120 }, { "delay": 86 }] },
            "日本 02": { "type": "Vmess", "history": [] },
            "DIRECT": { "type": "Direct" }, "REJECT": { "type": "Reject" }
        }});
        // 没有兜底规则提示：订阅里第一个策略组（被别的组引用也照样是它）。
        let r = current_route_from_proxies(&root, None).unwrap();
        assert_eq!(r.group, "节点选择");
        assert_eq!(r.chain, ["节点选择", "自动选择", "香港 01"]);
        assert_eq!((r.node.as_str(), r.delay_ms), ("香港 01", Some(86)));
        // 兜底规则 MATCH 指向的组优先；它不是策略组（DIRECT）或不存在时退回第一个策略组。
        let rules = json!({ "rules": [
            { "type": "DomainSuffix", "payload": "t.me", "proxy": "Telegram" },
            { "type": "Match", "payload": "", "proxy": "漏网之鱼" } ] });
        let hint = match_target_from_rules(&rules);
        assert_eq!(hint.as_deref(), Some("漏网之鱼"));
        let r = current_route_from_proxies(&root, hint.as_deref()).unwrap();
        assert_eq!(r.chain, ["漏网之鱼", "节点选择", "自动选择", "香港 01"]);
        assert_eq!(current_route_from_proxies(&root, Some("DIRECT")).unwrap().group, "节点选择");
        assert_eq!(current_route_from_proxies(&root, Some("不存在")).unwrap().group, "节点选择");
        assert_eq!(match_target_from_rules(&json!({ "rules": [] })), None);

        // 手动选了直连：如实报 DIRECT；没测过延迟不编造。
        let mut direct = root.clone();
        direct["proxies"]["节点选择"]["now"] = json!("DIRECT");
        let r = current_route_from_proxies(&direct, None).unwrap();
        assert_eq!((r.node.as_str(), r.delay_ms), ("DIRECT", None));
        let mut untested = root.clone();
        untested["proxies"]["自动选择"]["now"] = json!("日本 02");
        assert_eq!(current_route_from_proxies(&untested, None).unwrap().delay_ms, None);

        // proxy-provider 的节点不在 /proxies 里：当作节点，延迟未知。
        let mut provider = root.clone();
        provider["proxies"]["自动选择"]["now"] = json!("机场 新加坡 03");
        let r = current_route_from_proxies(&provider, None).unwrap();
        assert_eq!((r.node.as_str(), r.delay_ms), ("机场 新加坡 03", None));
        // 负载均衡等没有 now 的组：停在这个组。
        let mut lb = root.clone();
        lb["proxies"]["自动选择"] = json!({ "type": "LoadBalance", "all": ["香港 01", "日本 02"] });
        assert_eq!(current_route_from_proxies(&lb, None).unwrap().node, "自动选择");

        // 没有 GLOBAL 又没有提示、只有节点、组互相引用成环：都不猜。
        let mut no_global = root.clone();
        no_global["proxies"].as_object_mut().unwrap().remove("GLOBAL");
        assert_eq!(current_route_from_proxies(&no_global, None), None);
        assert_eq!(current_route_from_proxies(&no_global, Some("节点选择")).unwrap().node, "香港 01");
        assert_eq!(current_route_from_proxies(&json!({ "proxies": { "a": { "type": "Shadowsocks" } } }), None), None);
        let cyc = json!({ "proxies": {
            "GLOBAL": { "type": "Selector", "all": ["A", "B"] },
            "A": { "type": "Selector", "now": "B", "all": ["B"] },
            "B": { "type": "Selector", "now": "A", "all": ["A"] } } });
        assert_eq!(current_route_from_proxies(&cyc, None), None);
        assert_eq!(current_route_from_proxies(&json!({}), None), None);
    }

    #[test]
    fn subscription_ua_validation_distinguishes_keep_reset_and_invalid() {
        assert_eq!(subscription_user_agent(None, Some("Saved/1")).unwrap().as_deref(), Some("Saved/1"));
        assert_eq!(subscription_user_agent(Some(""), Some("Saved/1")).unwrap(), None);
        assert!(subscription_user_agent(Some("Client/1\r\nX-Extra: value"), None).is_err());
        assert!(subscription_user_agent(Some(&"x".repeat(257)), None).is_err());
    }

    #[tokio::test]
    async fn subscription_download_uses_explicit_ua_and_keeps_it_on_refresh() {
        const UA: &str = "FlClash/v0.9.5 clash-verge Platform/android";
        const YAML: &str = "proxies:\n  - name: local\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/subscription/secret-path", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for expected in [DEFAULT_SUBSCRIPTION_UA, UA, UA] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                    assert!(request.len() < 4096);
                }
                let request = String::from_utf8(request).unwrap();
                let ua = request.lines().find_map(|line| {
                    let (key, val) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("user-agent").then(|| val.trim())
                });
                assert_eq!(ua, Some(expected));
                let (result, body) = if expected == UA { ("200 OK", YAML) } else { ("403 Forbidden", "") };
                stream.write_all(format!(
                    "HTTP/1.1 {result}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len(),
                ).as_bytes()).await.unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let err = import_subscription_url(dir.path(), Some(&url), None).await.unwrap_err();
        assert!(err.contains("HTTP 403") && !err.contains("secret-path"));
        assert!(!status(dir.path()).has_subscription);
        let imported = import_subscription_url_with_user_agent(dir.path(), Some(&url), None, Some(UA)).await.unwrap();
        assert!(imported.status.has_custom_subscription_user_agent);
        assert!(!serde_json::to_string(&imported).unwrap().contains("secret-path"));
        assert!(import_subscription_url(dir.path(), None, None).await.unwrap().status.has_subscription);
        server.await.unwrap();
    }

    fn conn(id: &str, host: &str, rule: &str, payload: &str, chain: &[&str], up: u64, down: u64) -> Value {
        json!({
            "id": id,
            "metadata": { "host": host, "destinationPort": "443", "network": "tcp" },
            "chains": chain,
            "rule": rule,
            "rulePayload": payload,
            "upload": up,
            "download": down,
            "start": "2026-12-16T00:00:00.000Z"
        })
    }

    #[test]
    fn hits_diff_records_new_and_completes_closed() {
        // covers: R190
        let first = json!({ "connections": [
            conn("a", "www.example.com", "DomainSuffix", "example.com", &["香港 01", "节点选择"], 10, 20),
            conn("b", "cdn.test", "Match", "", &["DIRECT"], 1, 2),
        ]});
        let (prev, diff) = diff_connections(&HashMap::new(), &first, 1_000);
        assert_eq!(diff.new.len(), 2);
        assert!(diff.updates.is_empty());
        assert_eq!(diff.new[0].1.rule_type, "DOMAIN-SUFFIX");
        assert_eq!(diff.new[0].1.host, "www.example.com");
        // /connections chains 叶子在前，内部 chain 组在前、节点在末端。
        assert_eq!(diff.new[0].1.chain, ["节点选择", "香港 01"]);
        assert_eq!(normalize_rule_type("IPCIDR"), "IP-CIDR");
        assert_eq!(normalize_rule_type("IPCIDR6"), "IP-CIDR6");

        // 第二轮：a 流量增长，b 消失（关闭补全），c 新出现；两次采样间生灭的短连接漏采（采样边界）。
        let second = json!({ "connections": [
            conn("a", "www.example.com", "DomainSuffix", "example.com", &["香港 01", "节点选择"], 30, 90),
            conn("c", "ads.test", "DomainKeyword", "ads", &["REJECT", "广告拦截"], 0, 0),
        ]});
        let (_prev, diff) = diff_connections(&prev, &second, 2_000);
        assert_eq!(diff.new.len(), 1);
        assert_eq!(diff.new[0].0, "c");
        let closed: Vec<_> = diff.updates.iter().filter(|u| u.closed).collect();
        assert_eq!(closed.len(), 1);
        assert_eq!((closed[0].id.as_str(), closed[0].upload, closed[0].download), ("b", 1, 2));
        let grown = diff.updates.iter().find(|u| u.id == "a").unwrap();
        assert_eq!((grown.upload, grown.download, grown.closed), (30, 90, false));
    }

    #[test]
    fn hits_store_aggregates_and_caps_ring() {
        // covers: R190
        let mut store = HitsStore::new();
        let first = json!({ "connections": [
            conn("a", "www.example.com", "DomainSuffix", "example.com", &["香港 01", "节点选择"], 10, 20),
            conn("b", "www.example.com", "DomainSuffix", "example.com", &["香港 01", "节点选择"], 5, 5),
            conn("c", "cdn.test", "Match", "", &["DIRECT"], 1, 2),
            conn("d", "ads.test", "DomainKeyword", "ads", &["REJECT", "广告拦截"], 0, 0),
        ]});
        let (prev, diff) = diff_connections(&HashMap::new(), &first, 1_000);
        store.apply_diff(diff);
        let second = json!({ "connections": [
            conn("a", "www.example.com", "DomainSuffix", "example.com", &["香港 01", "节点选择"], 30, 90),
        ]});
        let (_prev, diff) = diff_connections(&prev, &second, 2_000);
        store.apply_diff(diff);

        assert_eq!((store.total, store.direct, store.proxy, store.reject), (4, 1, 2, 1));
        // 流量只计增量：a 30/90 + b 5/5 + c 1/2。
        assert_eq!((store.upload, store.download), (36, 97));
        let rule = store.sorted_rules().into_iter().find(|r| r.payload == "example.com").unwrap();
        assert_eq!((rule.count, rule.upload, rule.download), (2, 35, 95));
        assert_eq!(rule.recent_hosts, ["www.example.com"]);
        let host = sorted_names(&store.hosts).into_iter().find(|h| h.name == "www.example.com").unwrap();
        assert_eq!(host.count, 2);
        assert_eq!(sorted_names(&store.groups)[0].name, "节点选择");
        assert_eq!(sorted_names(&store.nodes).iter().find(|n| n.name == "DIRECT").unwrap().count, 1);
        // b/c/d 已关闭，a 仍打开。
        let recent = store.recent(10);
        assert_eq!(recent.iter().filter(|d| d.closed).count(), 3);
        store.finalize_open();
        assert!(store.recent(10).iter().all(|d| d.closed));

        // 环形缓冲上限：聚合保留全部计数，记录只留最近 2000 条。
        let mut big = HitsStore::new();
        for i in 0..(HITS_CAPACITY + 5) {
            big.record_new(
                format!("id-{i}"),
                FlowDecision { host: format!("h{i}.test"), chain: vec!["DIRECT".into()], ..Default::default() },
            );
        }
        assert_eq!(big.records.len(), HITS_CAPACITY);
        assert_eq!(big.total, (HITS_CAPACITY + 5) as u64);
        assert_eq!(big.recent(1)[0].host, format!("h{}.test", HITS_CAPACITY + 4));
    }

    #[test]
    fn hits_persist_restore_clear_and_record_toggle() {
        // covers: R190
        let dir = tempfile::tempdir().unwrap();
        // 模拟 daemon 采集后落盘。
        {
            let store = hits_store(dir.path());
            let mut guard = store.lock().unwrap();
            guard.record_new(
                "a".into(),
                FlowDecision {
                    at_ms: 1_000,
                    host: "www.example.com".into(),
                    port: 443,
                    network: "tcp".into(),
                    rule_type: "DOMAIN-SUFFIX".into(),
                    rule_payload: "example.com".into(),
                    chain: vec!["节点选择".into(), "香港 01".into()],
                    upload: 10,
                    download: 20,
                    closed: false,
                },
            );
            persist_hits(dir.path(), &mut guard).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(engine_dir(dir.path()).join(HITS_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // 从落盘快照恢复：聚合保留，打开中的记录视为已关闭。
        let restored = HitsStore::from_snapshot(load_hits_snapshot(dir.path()).unwrap());
        assert_eq!(restored.total, 1);
        assert_eq!(restored.recent(1)[0].host, "www.example.com");
        assert!(restored.recent(1)[0].closed);
        assert!(restored.recording);

        // 关闭记录开关持久化；清空后聚合与记录归零且落盘为空快照。
        assert!(!hits_set_recording(dir.path(), false).unwrap());
        assert!(!HitsStore::from_snapshot(load_hits_snapshot(dir.path()).unwrap()).recording);
        hits_clear(dir.path()).unwrap();
        let cleared = HitsStore::from_snapshot(load_hits_snapshot(dir.path()).unwrap());
        assert_eq!(cleared.total, 0);
        assert!(cleared.recent(10).is_empty());
        assert!(!cleared.recording, "清空不应擅自打开记录开关");
        assert_eq!(hits_stats_sync(dir.path()).total, 0);
    }

    #[test]
    fn hits_persist_adopts_newer_file_generation_instead_of_overwriting() {
        // covers: R190
        // 模拟两个进程同目录交错写：daemon 进程 store A 与 CLI 进程 store B。
        let dir = tempfile::tempdir().unwrap();
        let decision = |host: &str| FlowDecision {
            at_ms: 1_000,
            host: host.into(),
            port: 443,
            network: "tcp".into(),
            rule_type: "MATCH".into(),
            chain: vec!["DIRECT".into()],
            ..Default::default()
        };
        let mut daemon = HitsStore::new();
        daemon.record_new("a".into(), decision("a.test"));
        persist_hits(dir.path(), &mut daemon).unwrap();

        // CLI 进程从落盘快照起步，清空并 bump generation 落盘。
        let mut cli = HitsStore::from_snapshot(load_hits_snapshot(dir.path()).unwrap());
        cli.clear();
        cli.generation = cli.generation.saturating_add(1);
        persist_hits(dir.path(), &mut cli).unwrap();
        assert_eq!(load_hits_snapshot(dir.path()).unwrap().total, 0);

        // daemon 不知情地继续记录并落盘：复查发现文件 generation 更新，
        // 放弃本次写并整表采用文件快照，已清空的记录不被写回。
        daemon.record_new("b".into(), decision("b.test"));
        persist_hits(dir.path(), &mut daemon).unwrap();
        assert_eq!(daemon.total, 0);
        assert_eq!(daemon.generation, cli.generation);
        assert_eq!(load_hits_snapshot(dir.path()).unwrap().total, 0);

        // CLI 再关闭记录开关（bump generation）；daemon 旧 generation 落盘同样被放弃，
        // 开关不被写回开。
        cli.recording = false;
        cli.generation = cli.generation.saturating_add(1);
        persist_hits(dir.path(), &mut cli).unwrap();
        daemon.record_new("c".into(), decision("c.test"));
        persist_hits(dir.path(), &mut daemon).unwrap();
        assert!(!daemon.recording);
        assert_eq!(daemon.total, 0);
        assert!(!load_hits_snapshot(dir.path()).unwrap().recording);

        // 原子写 tmp 带 pid 且不留残留文件。
        let tmp_name = atomic_tmp_path(&engine_dir(dir.path()).join(HITS_FILE));
        assert!(
            tmp_name.file_name().unwrap().to_string_lossy().contains(&std::process::id().to_string()),
            "{tmp_name:?}"
        );
        let leftovers: Vec<_> = std::fs::read_dir(engine_dir(dir.path()))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn hits_corrupt_snapshot_fails_closed_instead_of_defaulting_recording_on() {
        // covers: R190
        // 完全不可解析：开关回落为关，不默认开。
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(engine_dir(dir.path())).unwrap();
        std::fs::write(engine_dir(dir.path()).join(HITS_FILE), b"{\"recording\": tru").unwrap();
        assert!(!hits_recording(dir.path()));

        // 开关可读但其余字段损坏：保留可读开关（关）。
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(engine_dir(dir.path())).unwrap();
        std::fs::write(
            engine_dir(dir.path()).join(HITS_FILE),
            br#"{"generation": 7, "recording": false, "records": "broken"}"#,
        )
        .unwrap();
        assert!(!hits_recording(dir.path()));
        assert_eq!(hits_stats_sync(dir.path()).total, 0);

        // 损坏文件落盘修复：旧 store 记录开、文件开关关（同 generation），
        // persist 先停记再写出完好快照，不把开关写回开。
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(engine_dir(dir.path())).unwrap();
        std::fs::write(
            engine_dir(dir.path()).join(HITS_FILE),
            br#"{"generation": 0, "recording": false, "records": "broken"}"#,
        )
        .unwrap();
        let mut store = HitsStore::new();
        assert!(store.recording);
        persist_hits(dir.path(), &mut store).unwrap();
        assert!(!store.recording);
        assert!(!load_hits_snapshot(dir.path()).unwrap().recording);

        // 用户显式重新开启仍可覆盖损坏文件。
        assert!(hits_set_recording(dir.path(), true).unwrap());
        assert!(load_hits_snapshot(dir.path()).unwrap().recording);
    }

    #[test]
    fn hits_wire_truncates_to_byte_budget() {
        // covers: R190
        use nexus_wire::management::{SubscriptionFlow, SubscriptionHits, SubscriptionNameHits, SubscriptionRuleHits};
        let long = "x".repeat(2_000);
        let hits = SubscriptionHits {
            recording: true,
            total: 500,
            rules: (0..100)
                .map(|i| SubscriptionRuleHits {
                    rule_type: "DOMAIN-SUFFIX".into(),
                    payload: format!("{i}-{long}"),
                    count: 1,
                    upload: 0,
                    download: 0,
                    last_at_ms: 1,
                    recent_hosts: vec![long.clone(); 20],
                })
                .collect(),
            hosts: (0..50)
                .map(|i| SubscriptionNameHits {
                    name: format!("{i}-{long}"),
                    count: 1,
                    upload: 0,
                    download: 0,
                    last_at_ms: 1,
                })
                .collect(),
            groups: Vec::new(),
            nodes: Vec::new(),
            recent: (0..500)
                .map(|i| SubscriptionFlow {
                    at_ms: i,
                    host: long.clone(),
                    port: 443,
                    network: "tcp".into(),
                    rule_type: "MATCH".into(),
                    rule_payload: long.clone(),
                    chain: vec![long.clone(); 4],
                    upload: 0,
                    download: 0,
                    closed: true,
                })
                .collect(),
            ..Default::default()
        };
        assert!(serde_json::to_vec(&hits).unwrap().len() > nexus_wire::MAX_FRAME);
        let truncated = apply_hits_wire_budget(hits, HITS_WIRE_BUDGET);
        let encoded = serde_json::to_vec(&truncated).unwrap().len();
        assert!(encoded <= HITS_WIRE_BUDGET, "JSON 估算 {encoded} 应不超预算 {HITS_WIRE_BUDGET}");
        assert!(encoded < nexus_wire::MAX_FRAME);
        // 聚合优先占预算、recent 用余量：两者都被截断但不为空。
        assert!(!truncated.rules.is_empty() && truncated.rules.len() < 100);
        assert!(!truncated.recent.is_empty() && truncated.recent.len() < 500);
        // 小预算下同样不超（只剩标量基座）。
        let tiny = apply_hits_wire_budget(truncated, 512);
        assert!(serde_json::to_vec(&tiny).unwrap().len() <= 512);
    }

    #[test]
    fn hits_never_hit_rules_subtracts_aggregates() {
        // covers: R190
        let all = parse_rules_json(&json!({ "rules": [
            { "type": "DomainSuffix", "payload": "example.com", "proxy": "节点选择" },
            { "type": "GeoIP", "payload": "CN", "proxy": "DIRECT" },
            { "type": "Match", "payload": "", "proxy": "漏网之鱼" },
        ]}));
        assert_eq!(all[0].rule_type, "DOMAIN-SUFFIX");
        assert_eq!(all[1].rule_type, "GEOIP");
        let agg = vec![RuleHitAgg {
            rule_type: "DOMAIN-SUFFIX".into(),
            payload: "Example.COM".into(),
            count: 3,
            ..Default::default()
        }];
        let never = never_hit_rules(&all, &agg);
        assert_eq!(never.len(), 2);
        assert_eq!(never[0].rule_type, "GEOIP");
        assert_eq!(never[1].rule_type, "MATCH");
        let merged = merge_all_rules(&all, &agg);
        assert_eq!(merged[0].count, 3);
        assert!(!merged[0].never_hit);
        assert!(merged[1].never_hit);
    }

    #[test]
    fn domain_test_matches_rule_subset_and_marks_approximate() {
        // covers: R190
        let yaml = "\
mode: rule
proxies:
  - name: 香港 01
    type: socks5
    server: 127.0.0.1
    port: 1080
rules:
  - DOMAIN,exact.test,DIRECT
  - DOMAIN-SUFFIX,example.com,节点选择
  - DOMAIN-KEYWORD,tracker,广告拦截
  - GEOIP,CN,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,fd00::/8,DIRECT
  - DST-PORT,8443,节点选择
  - RULE-SET,ads,REJECT
  - MATCH,漏网之鱼
";
        let rules = parse_rules_yaml(yaml);
        assert_eq!(rules.len(), 9);
        assert_eq!(rules[8].target, "漏网之鱼");

        let (m, skipped) = match_rules(&rules, "www.example.com", Some(443));
        assert_eq!(m.unwrap().target, "节点选择");
        assert!(skipped.is_empty(), "命中前没有跳过规则时不标近似：{skipped:?}");

        let (m, _) = match_rules(&rules, "exact.test", None);
        assert_eq!(m.unwrap().rule_type, "DOMAIN");
        let (m, _) = match_rules(&rules, "notexact.test", None);
        assert_eq!(m.unwrap().rule_type, "MATCH");

        // GEOIP/RULE-SET 无法本地判定；IP-CIDR6 无 no-resolve、域名输入需解析后才能
        // 比 CIDR，同样跳过标注（带 no-resolve 的 IP-CIDR 确定不命中、不算跳过）。
        // MATCH 仍给出但结果近似。
        let (m, skipped) = match_rules(&rules, "other.test", Some(443));
        assert_eq!(m.unwrap().rule_type, "MATCH");
        assert_eq!(skipped.len(), 3, "{skipped:?}");
        assert!(skipped[0].contains("GEOIP"));
        assert!(skipped[1].contains("IP-CIDR6"));
        assert!(skipped[2].contains("RULE-SET"));
        assert!(!skipped.iter().any(|s| s.contains("no-resolve")));

        // IP 输入走 CIDR；IPv6 走 IP-CIDR6。
        let (m, _) = match_rules(&rules, "10.1.2.3", Some(443));
        assert_eq!(m.unwrap().rule_type, "IP-CIDR");
        let (m, _) = match_rules(&rules, "fd00::1", Some(443));
        assert_eq!(m.unwrap().rule_type, "IP-CIDR6");
        // DST-PORT 需要端口：给了端口命中，没给则跳过标注。
        let (m, _) = match_rules(&rules, "other.test", Some(8443));
        assert_eq!(m.unwrap().rule_type, "DST-PORT");
        let (_m, skipped) = match_rules(&rules, "other.test", None);
        assert!(skipped.iter().any(|s| s.contains("DST-PORT")));

        assert_eq!(parse_test_target("https://WWW.Example.com/path?q=1").unwrap(), ("www.example.com".into(), None));
        assert_eq!(parse_test_target("example.com:8443").unwrap(), ("example.com".into(), Some(8443)));
        assert_eq!(parse_test_target("[fd00::1]:443").unwrap(), ("fd00::1".into(), Some(443)));
        assert!(parse_test_target("").is_err());
        assert!(parse_test_target("example.com:notaport").is_err());
    }

    #[test]
    fn domain_test_ip_cidr_without_no_resolve_is_approximate_for_domain_input() {
        // covers: R190
        // 无 no-resolve：域名输入时引擎会解析后比 CIDR，本地无法判定 → skipped/近似。
        let rules = parse_rules_yaml(
            "rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT\n  - IP-CIDR6,fd00::/8,DIRECT\n  - MATCH,漏网之鱼\n",
        );
        let (m, skipped) = match_rules(&rules, "www.example.com", Some(443));
        assert_eq!(m.unwrap().rule_type, "MATCH");
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert!(skipped[0].contains("IP-CIDR,") && skipped[1].contains("IP-CIDR6"));

        // 带 no-resolve：域名确定不命中，不跳过、不标近似。
        let rules = parse_rules_yaml(
            "rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - IP-CIDR6,fd00::/8,DIRECT, no-resolve\n  - MATCH,漏网之鱼\n",
        );
        let (m, skipped) = match_rules(&rules, "www.example.com", Some(443));
        assert_eq!(m.unwrap().rule_type, "MATCH");
        assert!(skipped.is_empty(), "{skipped:?}");

        // IP 输入不受 no-resolve 影响，两种写法都正常命中 CIDR。
        for rules in [
            parse_rules_yaml("rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT\n  - MATCH,漏网之鱼\n"),
            parse_rules_yaml("rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - MATCH,漏网之鱼\n"),
        ] {
            let (m, skipped) = match_rules(&rules, "10.1.2.3", Some(443));
            assert_eq!(m.unwrap().rule_type, "IP-CIDR");
            assert!(skipped.is_empty());
        }
    }

    #[test]
    fn parse_connection_cleans_host_path_query_userinfo_and_port() {
        // covers: R190
        let host_of = |host: &str| {
            parse_connection(&conn("x", host, "Match", "", &["DIRECT"], 0, 0), 1_000)
                .unwrap()
                .1
                .host
        };
        assert_eq!(host_of("www.example.com/path/to?token=secret"), "www.example.com");
        assert_eq!(host_of("www.example.com?token=secret"), "www.example.com");
        assert_eq!(host_of("www.example.com#fragment"), "www.example.com");
        assert_eq!(host_of("user:pass@www.example.com:443/path?token=secret"), "www.example.com");
        assert_eq!(host_of("www.example.com:443"), "www.example.com");
        assert_eq!(host_of("[fd00::1]:443"), "fd00::1");
        // 裸 IPv6 含冒号，不能在第一个冒号处截断。
        assert_eq!(host_of("fd00::1"), "fd00::1");
        assert_eq!(host_of("10.1.2.3:8443"), "10.1.2.3");
    }

    #[tokio::test]
    async fn domain_test_without_subscription_errors_clearly() {
        // covers: R190
        let dir = tempfile::tempdir().unwrap();
        let err = test_domain(dir.path(), "example.com").await.unwrap_err();
        assert!(err.contains("尚未导入订阅"), "{err}");
        // 导入带 rules 的订阅后（引擎未运行）也能本地测试，节点如实为空。
        let raw = "proxies:\n  - name: p1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - MATCH,REJECT\n";
        import_subscription_yaml(dir.path(), raw, None, None).unwrap();
        let result = test_domain(dir.path(), "www.example.com").await.unwrap();
        assert_eq!(result.matched.unwrap().target, "DIRECT");
        assert!(!result.approximate);
        assert!(!result.engine_running);
        assert_eq!(result.current_node, None);
    }

    #[test]
    fn percent_encode_handles_unicode_and_spaces() {
        assert_eq!(percent_encode("HK 01"), "HK%2001");
        assert_eq!(percent_encode("香港"), "%E9%A6%99%E6%B8%AF");
        assert_eq!(percent_encode("Proxy-1_a.b~"), "Proxy-1_a.b~");
    }

    #[test]
    fn import_and_status_redact_subscription_url_and_never_expose_secret() {
        let dir = tempfile::tempdir().unwrap();
        let raw = "allow-lan: true\ntun:\n  enable: true\nproxies:\n  - name: p1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n";
        let summary = import_subscription_yaml(
            dir.path(),
            raw,
            Some("MyAirport".into()),
            Some("https://sub.example.com/clash?token=supersecret".into()),
        )
        .unwrap();
        assert_eq!(
            summary.subscription_url_redacted.as_deref(),
            Some("https://sub.example.com/<redacted>?<redacted>")
        );
        assert!(summary.stripped_keys.contains(&"allow-lan".to_string()));
        assert!(summary.stripped_keys.contains(&"tun".to_string()));
        assert!(!serde_json::to_string(&summary).unwrap().contains("supersecret"));
    }

    #[cfg(unix)]
    #[test]
    fn status_downgrades_stale_running_pid_to_stopped() {
        let dir = tempfile::tempdir().unwrap();
        save_runtime_state(
            dir.path(),
            &EngineRuntimeState {
                state: "running".into(),
                pid: Some(999_999_999),
                socks_addr: Some("127.0.0.1:17891".into()),
                controller_addr: Some("127.0.0.1:19091".into()),
                started_at_ms: Some(1_700_000_000_000),
                restart_count: 0,
                generation: 1,
                last_error: None,
                binary_found: true,
                binary_path: None,
            },
        );
        let view = status(dir.path());
        assert!(!view.running);
        assert_eq!(view.state, "stopped");
        assert_eq!(view.pid, None);
        // 确认 runtime.json 已被就地修正
        let persisted = load_runtime_state(dir.path());
        assert_eq!(persisted.state, "stopped");
        assert_eq!(persisted.pid, None);
    }

    #[test]
    fn empty_subscription_cannot_overwrite_valid_subscription_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let valid = "proxies:\n  - name: p1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n";
        let s1 = import_subscription_yaml(dir.path(), valid, Some("Good".into()), None).unwrap();
        assert_eq!(s1.proxy_count, 1);

        let empty = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
        let err = import_subscription_yaml(dir.path(), empty, None, None).unwrap_err();
        assert!(err.contains("proxies 为空"));
        // 确认原有订阅内容未被覆盖
        let cached = std::fs::read_to_string(engine_dir(dir.path()).join(RAW_SUB_FILE)).unwrap();
        assert!(cached.contains("name: p1"));

        // 显式 force 允许覆盖
        let s2 = import_subscription_yaml_with_force(dir.path(), empty, None, None, true).unwrap();
        assert_eq!(s2.proxy_count, 0);
    }

    #[test]
    fn diagnose_engine_exit_translates_missing_field_into_actionable_chinese() {
        let log = "2026-12-03 ERROR clash_rs: invalid config: missing field `skip-cert-verify` at line 12\n";
        let msg = diagnose_engine_exit("exit status: 1", log);
        assert!(msg.contains("skip-cert-verify"), "{msg}");
        assert!(msg.contains("下一步"), "{msg}");
        assert!(!msg.contains("engine.log"), "不应只让用户去翻 engine.log：{msg}");
    }

    #[test]
    fn diagnose_engine_exit_redacts_secrets_and_handles_port_conflict() {
        let port_msg = diagnose_engine_exit("exit status: 1", "Error: Address already in use (os error 98)");
        assert!(port_msg.contains("端口被占用") && port_msg.contains("下一步"), "{port_msg}");

        let secret_msg = diagnose_engine_exit("exit status: 1", "ERROR Bearer super_secret_token_123");
        assert!(!secret_msg.contains("super_secret_token_123"), "{secret_msg}");
        assert!(secret_msg.contains("下一步"), "{secret_msg}");
    }
}

#[cfg(test)]
mod r271_remote_observation_tests {
    // covers: R271
    use super::*;

    #[test]
    fn redacts_subscription_credentials_in_errors() {
        let raw = "导入失败：Get \"https://user:secret-token@sub.example.com/api/v1?token=abc123&flag=1#frag\": dial error";
        let out = redact_remote_error(raw);
        assert!(!out.contains("secret-token"), "userinfo 必须去除：{out}");
        assert!(!out.contains("abc123"), "query token 必须去除：{out}");
        assert!(!out.contains("frag"), "fragment 必须去除：{out}");
        assert!(out.contains("https://sub.example.com/api/v1"), "保留 scheme/host/path：{out}");
        assert!(out.contains("dial error"), "保留错误上下文：{out}");

        // 非 http(s) 文本与普通错误不受影响。
        let plain = redact_remote_error("引擎退出：Address already in use");
        assert_eq!(plain, "引擎退出：Address already in use");
    }

    #[test]
    fn truncates_long_error_by_chars() {
        let raw = "错".repeat(800);
        let out = redact_remote_error(&raw);
        assert!(out.chars().count() <= 501, "应截断到 500 字符加省略号");
        assert!(out.ends_with('…'));
    }

    #[tokio::test]
    async fn empty_data_dir_yields_safe_stopped_observation() {
        let dir = tempfile::tempdir().unwrap();
        let obs = remote_observation(dir.path()).await;
        assert!(!obs.enabled);
        assert!(!obs.running);
        assert_eq!(obs.state, "stopped");
        assert!(obs.selections.is_empty());
        assert_eq!(obs.selections_source, "unavailable");
        assert!(obs.last_error.is_none());
        assert_eq!(obs.rule_count, 0);
    }
}
