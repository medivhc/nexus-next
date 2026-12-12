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
use std::collections::HashMap;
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

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入 {} 失败：{e}", path.display()))?;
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
    let cfg = load_config(data_dir).unwrap_or_default();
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

/// 随 daemon 运行的本地代理引擎监督循环。
pub async fn run_supervisor(
    data_dir: PathBuf,
    ctl_tx: mpsc::Sender<CtlCall>,
    stop: oneshot::Receiver<()>,
) {
    run_supervisor_with(data_dir, ctl_tx, stop, allocate_loopback_ports).await
}

/// [`run_supervisor`] 的实现；回环端口分配可注入，便于测试分配失败时的 fail-closed 行为。
async fn run_supervisor_with(
    data_dir: PathBuf,
    ctl_tx: mpsc::Sender<CtlCall>,
    mut stop: oneshot::Receiver<()>,
    allocate_ports: fn() -> Result<(u16, u16), String>,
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

    loop {
        let cfg = load_config(&data_dir).unwrap_or_default();
        if !cfg.enabled {
            if let Some(child) = managed.take() {
                stop_child(child).await;
            }
            // 关闭引擎即恢复直连出站（Direct），不恢复启用引擎之前的默认出站设置。
            // 恢复失败时默认出站仍指向已停止的回环 SOCKS5 端口，连接失败而不是泄露（仍是 fail-closed）。
            if active_ports.take().is_some() || last_generation.is_some_and(|g| g != cfg.generation) {
                if let Err(e) = set_daemon_default_outbound(&ctl_tx, Outbound::Direct).await {
                    eprintln!("nexus proxy-engine: 停用引擎后恢复直连出站失败：{e}");
                }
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
                None => match allocate_ports() {
                    Ok(ports) => {
                        active_ports = Some(ports);
                        ports
                    }
                    Err(e) => {
                        // 没有回环端口可指向：把默认出站锁到阻断，绝不保持原值（可能是直连）。
                        let last_error = match set_daemon_default_outbound(&ctl_tx, Outbound::Reject).await {
                            Ok(()) => format!("{e}（默认出站已阻断，稍后重试）"),
                            Err(lock) => format!("{e}；且无法把默认出站锁定为阻断：{lock}（稍后重试）"),
                        };
                        eprintln!("nexus proxy-engine: {last_error}");
                        save_runtime_state(
                            &data_dir,
                            &EngineRuntimeState {
                                state: "error".into(),
                                last_error: Some(last_error),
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
            if let Err(e) = set_daemon_default_outbound(&ctl_tx, Outbound::Socks5(socks_addr.clone())).await {
                // 没锁上就不能假装已锁定：如实记进运行态，不继续启动/重启子进程，下一轮重试。
                let msg = format!("无法把默认出站锁定到本地代理引擎 {socks_addr}：{e}（稍后重试）");
                eprintln!("nexus proxy-engine: {msg}");
                let mut rt = load_runtime_state(&data_dir);
                rt.state = "error".into();
                rt.generation = cfg.generation;
                rt.restart_count = restart_count;
                rt.last_error = Some(msg);
                save_runtime_state(&data_dir, &rt);
                tokio::select! {
                    _ = &mut stop => break,
                    _ = notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                }
            }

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

        tokio::select! {
            _ = &mut stop => break,
            _ = notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
    }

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

        let (status, headers, body) = tokio::time::timeout(FETCH_TIMEOUT, async {
            let stream = TcpStream::connect((host.as_str(), port))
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

fn webpki_tls_config() -> Result<rustls::ClientConfig, String> {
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

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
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

    /// 扮演 daemon 的控制面：记下每次 `RouteDefaultSet`，并按 `reply_err` 决定成功还是失败。
    fn fake_daemon(
        reply_err: Option<&'static str>,
    ) -> (mpsc::Sender<CtlCall>, Arc<Mutex<Vec<Outbound>>>) {
        let (tx, mut rx) = mpsc::channel::<CtlCall>(16);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            while let Some((req, _, server)) = rx.recv().await {
                if let CtlRequest::RouteDefaultSet { outbound } = req {
                    seen2.lock().unwrap().push(outbound.clone());
                    let resp = match reply_err {
                        Some(msg) => CtlResponse::Error(nexus_wire::WireError::new(
                            nexus_wire::ErrorCode::Internal,
                            msg,
                        )),
                        None => CtlResponse::DefaultOutbound(outbound),
                    };
                    let _ = server.tx.send(resp).await;
                }
            }
        });
        (tx, seen)
    }

    fn enable_engine_without_binary(dir: &Path) {
        let cfg = EngineConfig {
            enabled: true,
            generation: 1,
            binary_path: Some(dir.join("no-such-clash-rs").display().to_string()),
            ..Default::default()
        };
        save_config(dir, &cfg).unwrap();
    }

    // 启用引擎但分配不到回环端口：默认出站必须被锁到阻断，不能保持原值（可能是直连）。
    #[tokio::test]
    async fn port_allocation_failure_locks_default_outbound_to_reject() {
        // covers: R142
        let dir = tempfile::tempdir().unwrap();
        enable_engine_without_binary(dir.path());
        let (ctl_tx, seen) = fake_daemon(None);
        let (stop_tx, stop_rx) = oneshot::channel();
        let sup = tokio::spawn(run_supervisor_with(
            dir.path().to_path_buf(),
            ctl_tx,
            stop_rx,
            || Err("模拟：无法分配本地 SOCKS5 端口".into()),
        ));
        tokio::time::sleep(Duration::from_millis(600)).await;
        let rt = load_runtime_state(dir.path());
        let _ = stop_tx.send(());
        sup.await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert!(seen.contains(&Outbound::Reject), "默认出站未被锁到阻断：{seen:?}");
        assert!(
            seen.iter().all(|o| *o == Outbound::Reject),
            "分配失败期间不应设成别的出站：{seen:?}"
        );
        assert_eq!(rt.state, "error");
        assert!(rt.last_error.unwrap_or_default().contains("模拟：无法分配"));
    }

    // 锁定默认出站失败时不能假装已锁定：记进运行态 last_error，并在下一轮重试。
    #[tokio::test]
    async fn default_outbound_lock_failure_is_recorded_and_retried() {
        // covers: R142
        let dir = tempfile::tempdir().unwrap();
        enable_engine_without_binary(dir.path());
        let (ctl_tx, seen) = fake_daemon(Some("模拟：daemon 拒绝更新默认出站"));
        let (stop_tx, stop_rx) = oneshot::channel();
        let sup = tokio::spawn(run_supervisor_with(
            dir.path().to_path_buf(),
            ctl_tx,
            stop_rx,
            || Ok((40001, 40002)),
        ));
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let rt = load_runtime_state(dir.path());
        let _ = stop_tx.send(());
        sup.await.unwrap();
        assert_eq!(rt.state, "error", "锁定失败时不应报告其他状态：{rt:?}");
        let err = rt.last_error.unwrap_or_default();
        assert!(err.contains("模拟：daemon 拒绝更新默认出站"), "last_error 未记录锁定失败：{err}");
        let seen = seen.lock().unwrap().clone();
        assert!(seen.len() >= 2, "锁定失败后应在下一轮重试：{seen:?}");
        assert!(seen.iter().all(|o| *o == Outbound::Socks5("127.0.0.1:40001".into())));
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
