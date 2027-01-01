//! Android 移动端轻内核接线（R409 / R410）：
//!
//! 1. 进程级单一共享 `OnceLock<tokio::runtime::Runtime>`，消除热点 JNI 调用反复建/毁 Tokio 运行时；
//! 2. 强制移动端 `NodeRole::Leaf` / `allow_transit = false`（在启动守护前向持久化存储写入 `transit-local-v1`）；
//! 3. 接线 `nexus_mobile_core` 四档 `MobilePowerPolicy`、`MobilePushInbox`（PushHub）、
//!    有界真 LRU `UidPackageCache` 及 25 MiB `MemoryFootprint` + `onTrimMemory` 裁剪守卫。

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use nexus_mesh_core::types::PowerProfile;
use nexus_mobile_core::budget::{
    BudgetVerdict, IOS_NE_HARD_LIMIT_BYTES, MOBILE_RSS_SOFT_LIMIT_BYTES, MemoryFootprint,
    TrimAction,
};
use nexus_mobile_core::power::{
    AutoPowerRules, DeviceEnvironment, MobilePowerPolicy, legacy_power_mode_name,
    parse_power_profile, resolve_effective_policy,
};
use nexus_mobile_core::push_hub::{MobilePushInbox, PushEnvelope, PushPayload};
use nexus_mobile_core::uid_cache::UidPackageCache;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const KEY_TRANSIT_LOCAL: &str = "transit-local-v1";

#[derive(Serialize, Deserialize)]
struct TransitLocalSeed {
    enabled: bool,
    limits: nexus_core_proto::connectivity::TransitLimits,
}

/// 进程级单一共享 JNI Tokio 运行时：避免管理/审批/状态/代理查询每次 JNI 调用新建并销毁 Tokio 线程与 epoll fd。
///
/// 使用 `worker_threads(1)` 的多线程运行时，使并发到达的 Java 线程可安全同时 `block_on` 而不竞争单线程 reactor 锁。
pub(crate) fn shared_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(4)
                .thread_name("nexus-jni-rt")
                .enable_all()
                .build()
                .map_err(|e| format!("无法初始化共享运行时：{e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// 强制移动端关闭 Transit / Relay 转发（R409 / F409-2）：
///
/// `nexus-cli::daemon` 启动时会调用 `node.set_transit_default(true)`，仅当 `transit-local-v1`
/// 尚未持久化时生效。此处在 Android 守护启动前显式持久化 `enabled: false`（保留原有 `limits`），
/// 零侵入确保 Android 节点始终保持 `Leaf / allow_transit = false`。
pub fn enforce_mobile_leaf_no_transit(data_dir: &Path) -> std::io::Result<()> {
    use nexus_sys::System;
    let system = nexus_sys_real::RealSystem::new(data_dir)?;
    let limits = match system.store_get(KEY_TRANSIT_LOCAL)? {
        Some(bytes) => postcard::from_bytes::<TransitLocalSeed>(&bytes)
            .map(|seed| seed.limits)
            .unwrap_or_default(),
        None => nexus_core_proto::connectivity::TransitLimits::default(),
    };
    let bytes = postcard::to_allocvec(&TransitLocalSeed {
        enabled: false,
        limits,
    })
    .map_err(std::io::Error::other)?;
    system.store_put(KEY_TRANSIT_LOCAL, &bytes)
}

/// 将 4 档规范名或旧 3 档名转换为 `nexus_net_core::power::PowerMode`（未识别回退 `Balanced` 保持旧兼容）。
pub fn parse_legacy_power_mode(raw: &str) -> nexus_net_core::power::PowerMode {
    match parse_power_profile(raw) {
        Some(profile) => nexus_net_core::power::PowerMode::parse(legacy_power_mode_name(profile)),
        None => nexus_net_core::power::PowerMode::parse(raw),
    }
}

/// 将 4 档或旧 3 档名称归一化为旧 `CtlRequest::SetPowerMode` 识别的字符串。
pub fn normalize_ctl_power_mode(raw: &str) -> String {
    match parse_power_profile(raw) {
        Some(profile) => legacy_power_mode_name(profile).to_string(),
        None => nexus_net_core::power::PowerMode::parse(raw)
            .as_str()
            .to_string(),
    }
}

/// 仅 `AlwaysOnMesh`（及旧 `realtime`）在有 Wi-Fi 时主动保持蜂窝在线。
pub fn should_keep_cellular(raw: &str) -> bool {
    match parse_power_profile(raw) {
        Some(profile) => MobilePowerPolicy::for_profile(profile).keep_cellular_with_wifi(),
        None => {
            let mode = nexus_net_core::power::PowerMode::parse(raw);
            nexus_net_core::power::PowerPolicy::for_mode(mode).keep_cellular_with_wifi
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcMemoryStats {
    pub vm_rss_bytes: Option<usize>,
    pub rss_anon_bytes: Option<usize>,
    pub rss_file_bytes: Option<usize>,
}

/// 解析 Linux/Android `/proc/self/status` 中的 `VmRSS` / `RssAnon` / `RssFile`（单位 KiB → 字节）。
pub fn parse_proc_status_memory(status_text: &str) -> ProcMemoryStats {
    let mut out = ProcMemoryStats::default();
    for line in status_text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let kib = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<usize>().ok());
        let bytes = kib.map(|k| k.saturating_mul(1024));
        match key.trim() {
            "VmRSS" => out.vm_rss_bytes = bytes,
            "RssAnon" => out.rss_anon_bytes = bytes,
            "RssFile" => out.rss_file_bytes = bytes,
            _ => {}
        }
    }
    out
}

fn read_proc_self_memory() -> ProcMemoryStats {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|text| parse_proc_status_memory(&text))
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        ProcMemoryStats::default()
    }
}

#[derive(Debug)]
pub struct MobileCoreState {
    rules: AutoPowerRules,
    env: DeviceEnvironment,
    policy: MobilePowerPolicy,
    push_inbox: MobilePushInbox,
    uid_cache: UidPackageCache,
    trim_events: u64,
}

impl Default for MobileCoreState {
    fn default() -> Self {
        let rules = AutoPowerRules::default();
        let env = DeviceEnvironment {
            charging: false,
            on_wifi: true,
            screen_on: true,
            screen_off_secs: 0,
            battery_pct: 100,
        };
        let policy = resolve_effective_policy(rules, env);
        Self {
            rules,
            env,
            policy,
            push_inbox: MobilePushInbox::new(),
            uid_cache: UidPackageCache::default(),
            trim_events: 0,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PolicyRequest {
    base_profile: Option<String>,
    auto_switch_enabled: Option<bool>,
    charging_wifi_profile: Option<String>,
    screen_off_quiesce_secs: Option<u32>,
    low_battery_pct: Option<u8>,
    charging: Option<bool>,
    on_wifi: Option<bool>,
    screen_on: Option<bool>,
    screen_off_secs: Option<u32>,
    battery_pct: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PushInput {
    Envelope(PushEnvelope),
    Flat {
        event_id: u64,
        kind: String,
        #[serde(default)]
        approval_id: String,
        #[serde(default)]
        requester: String,
        #[serde(default)]
        summary: String,
        #[serde(default)]
        revision: u64,
        #[serde(default)]
        epoch: u64,
        #[serde(default)]
        changed_peers: u16,
        #[serde(default)]
        peer_short_hex: String,
    },
}

impl PushInput {
    fn into_envelope(self) -> Result<PushEnvelope, String> {
        match self {
            Self::Envelope(env) => Ok(env),
            Self::Flat {
                event_id,
                kind,
                approval_id,
                requester,
                summary,
                revision,
                epoch,
                changed_peers,
                peer_short_hex,
            } => {
                let payload = match kind.trim().to_ascii_lowercase().as_str() {
                    "approval_pending" => PushPayload::ApprovalPending {
                        approval_id,
                        requester,
                        summary,
                    },
                    "policy_revision" => PushPayload::PolicyRevision { revision },
                    "route_delta" => PushPayload::RouteDelta {
                        epoch,
                        changed_peers,
                    },
                    "peer_wake" => PushPayload::PeerWake { peer_short_hex },
                    other => return Err(format!("未知推送事件类型：{other}")),
                };
                Ok(PushEnvelope { event_id, payload })
            }
        }
    }
}

impl MobileCoreState {
    pub fn resolve_power_policy_json(&mut self, request_json: &str) -> String {
        let req: PolicyRequest = if request_json.trim().is_empty() {
            PolicyRequest {
                base_profile: None,
                auto_switch_enabled: None,
                charging_wifi_profile: None,
                screen_off_quiesce_secs: None,
                low_battery_pct: None,
                charging: None,
                on_wifi: None,
                screen_on: None,
                screen_off_secs: None,
                battery_pct: None,
            }
        } else {
            match serde_json::from_str(request_json) {
                Ok(req) => req,
                Err(e) => {
                    return serde_json::json!({
                        "ok": false,
                        "error": format!("电源策略请求不合法：{e}")
                    })
                    .to_string();
                }
            }
        };

        let mut next_rules = self.rules;
        if let Some(raw_base) = req.base_profile.as_deref() {
            match parse_power_profile(raw_base) {
                Some(profile) => next_rules.base_profile = profile,
                None => {
                    return serde_json::json!({
                        "ok": false,
                        "error": format!("未知电源档位：{raw_base}")
                    })
                    .to_string();
                }
            }
        }
        if let Some(auto_switch) = req.auto_switch_enabled {
            next_rules.auto_switch_enabled = auto_switch;
        }
        if let Some(raw_chg) = req.charging_wifi_profile.as_deref() {
            match parse_power_profile(raw_chg) {
                Some(profile) => next_rules.charging_wifi_profile = profile,
                None => {
                    return serde_json::json!({
                        "ok": false,
                        "error": format!("未知充电档位：{raw_chg}")
                    })
                    .to_string();
                }
            }
        }
        if let Some(secs) = req.screen_off_quiesce_secs {
            next_rules.screen_off_quiesce_secs = secs;
        }
        if let Some(low_pct) = req.low_battery_pct {
            next_rules.low_battery_pct = low_pct.min(100);
        }

        let mut next_env = self.env;
        if let Some(charging) = req.charging {
            next_env.charging = charging;
        }
        if let Some(on_wifi) = req.on_wifi {
            next_env.on_wifi = on_wifi;
        }
        if let Some(screen_on) = req.screen_on {
            next_env.screen_on = screen_on;
        }
        if let Some(screen_off_secs) = req.screen_off_secs {
            next_env.screen_off_secs = screen_off_secs;
        }
        if let Some(battery_pct) = req.battery_pct {
            next_env.battery_pct = battery_pct.min(100);
        }

        self.rules = next_rules;
        self.env = next_env;
        self.policy = resolve_effective_policy(self.rules, self.env);
        let p = self.policy;
        serde_json::json!({
            "ok": true,
            "profile": p.profile_name(),
            "legacy_power_mode": p.legacy_power_mode_name(),
            "node_role": p.node_role_name(),
            "allow_transit": p.allow_transit,
            "idle_poll_timers_enabled": p.idle_poll_timers_enabled,
            "use_single_push_channel": p.use_single_push_channel,
            "dormant_tunnel_when_idle": p.dormant_tunnel_when_idle,
            "lazy_p2p_punch_on_traffic": p.lazy_p2p_punch_on_traffic,
            "pause_probes_when_screen_off": p.pause_probes_when_screen_off,
            "keep_cellular_with_wifi": p.keep_cellular_with_wifi(),
            "nat_keepalive_min_secs": p.nat_keepalive_range_secs.0,
            "nat_keepalive_max_secs": p.nat_keepalive_range_secs.1,
            "max_idle_wakeups_per_min": p.max_idle_wakeups_per_min,
            "max_idle_tls_handshakes_per_hour": p.max_idle_tls_handshakes_per_hour,
            "idle_status_poll_interval_ms": p.idle_status_poll_interval_ms(),
        })
        .to_string()
    }

    pub fn on_push_event_json(&mut self, event_json: &str) -> String {
        let parsed = match serde_json::from_str::<PushInput>(event_json) {
            Ok(input) => match input.into_envelope() {
                Ok(env) => env,
                Err(err) => {
                    return serde_json::json!({ "ok": false, "error": err }).to_string();
                }
            },
            Err(e) => {
                return serde_json::json!({
                    "ok": false,
                    "error": format!("推送事件格式不合法：{e}")
                })
                .to_string();
            }
        };
        let accepted = self.push_inbox.on_push(parsed);
        serde_json::json!({
            "ok": true,
            "accepted": accepted,
            "pending": self.push_inbox.pending_len(),
            "estimated_bytes": self.push_inbox.estimated_bytes(),
        })
        .to_string()
    }

    pub fn drain_push_events_json(&mut self) -> String {
        let events = self.push_inbox.drain_all();
        serde_json::json!({
            "ok": true,
            "count": events.len(),
            "events": events,
        })
        .to_string()
    }

    pub fn uid_cache_get(&mut self, uid: i32, now_ms: u64) -> Option<String> {
        let uid = u32::try_from(uid).ok()?;
        self.uid_cache.get(uid, now_ms).map(str::to_owned)
    }

    pub fn uid_cache_insert(&mut self, uid: i32, package: &str, now_ms: u64) -> bool {
        let Ok(uid) = u32::try_from(uid) else {
            return false;
        };
        if package.trim().is_empty() {
            self.uid_cache.invalidate_uid(uid);
            return false;
        }
        self.uid_cache.insert(uid, package, now_ms);
        true
    }

    pub fn uid_cache_invalidate(&mut self, uid: i32) {
        if let Ok(uid) = u32::try_from(uid) {
            self.uid_cache.invalidate_uid(uid);
        } else {
            self.uid_cache.invalidate_all();
        }
    }

    pub fn uid_cache_clear(&mut self) {
        self.uid_cache.invalidate_all();
    }

    pub fn uid_cache_stats_json(&self) -> String {
        let (hits, misses) = self.uid_cache.stats();
        serde_json::json!({
            "ok": true,
            "len": self.uid_cache.len(),
            "cap": self.uid_cache.cap(),
            "hits": hits,
            "misses": misses,
            "estimated_bytes": self.uid_cache.estimated_bytes(),
        })
        .to_string()
    }

    fn build_footprint(&self, proc_mem: ProcMemoryStats) -> (MemoryFootprint, bool) {
        let uid_cache_bytes = self.uid_cache.estimated_bytes();
        let push_inbox_bytes = self.push_inbox.estimated_bytes();
        let mmap_readonly_bytes = proc_mem.rss_file_bytes.unwrap_or(0);
        // 优先用 RssAnon（进程私有匿名常驻页），避免把 Android Zygote 共享只读 framework.oat (RssFile) 误计入私有堆。
        let private_rss = proc_mem.rss_anon_bytes.or_else(|| {
            proc_mem
                .vm_rss_bytes
                .map(|rss| rss.saturating_sub(mmap_readonly_bytes))
        });
        let rss_available = proc_mem.vm_rss_bytes.is_some() || proc_mem.rss_anon_bytes.is_some();
        let base_runtime_bytes = private_rss
            .unwrap_or(0)
            .saturating_sub(uid_cache_bytes.saturating_add(push_inbox_bytes));
        let footprint = MemoryFootprint {
            base_runtime_bytes,
            fakeip_pool_bytes: 0,
            uid_cache_bytes,
            push_inbox_bytes,
            session_tables_bytes: 0,
            mmap_readonly_bytes,
        };
        (footprint, rss_available)
    }

    pub fn memory_budget_value(&self, proc_mem: ProcMemoryStats) -> serde_json::Value {
        let (footprint, rss_available) = self.build_footprint(proc_mem);
        let verdict: BudgetVerdict = footprint.evaluate();
        serde_json::json!({
            "ok": true,
            "rss_available": rss_available,
            "vm_rss_bytes": proc_mem.vm_rss_bytes,
            "rss_anon_bytes": proc_mem.rss_anon_bytes,
            "private_bytes": verdict.private_bytes(),
            "private_mib": (footprint.private_mib() * 100.0).round() / 100.0,
            "soft_limit_bytes": MOBILE_RSS_SOFT_LIMIT_BYTES,
            "ios_hard_limit_bytes": IOS_NE_HARD_LIMIT_BYTES,
            "uid_cache_bytes": footprint.uid_cache_bytes,
            "push_inbox_bytes": footprint.push_inbox_bytes,
            "mmap_readonly_bytes": footprint.mmap_readonly_bytes,
            "verdict": verdict.label(),
            "trim_recommended": verdict.trim_recommended(),
            "trim_events": self.trim_events,
        })
    }

    pub fn memory_budget_status_json(&self) -> String {
        self.memory_budget_value(read_proc_self_memory())
            .to_string()
    }

    pub fn on_trim_memory_with_proc(
        &mut self,
        level: i32,
        now_ms: u64,
        proc_mem: ProcMemoryStats,
    ) -> String {
        let (footprint, _) = self.build_footprint(proc_mem);
        let action = footprint.recommended_trim_action(Some(level));
        let uid_evicted = match action {
            TrimAction::None => 0,
            TrimAction::PurgeExpired => self.uid_cache.purge_expired(now_ms),
            TrimAction::TrimModerate {
                uid_cache_target,
                push_seen_target,
            } => {
                let mut evicted = self.uid_cache.purge_expired(now_ms);
                evicted += self.uid_cache.shrink_to(uid_cache_target);
                self.push_inbox.trim_history(push_seen_target);
                evicted
            }
            TrimAction::TrimCritical => {
                let evicted = self.uid_cache.len();
                self.uid_cache.invalidate_all();
                self.push_inbox.clear_seen_history();
                evicted
            }
        };
        if !matches!(action, TrimAction::None) {
            self.trim_events = self.trim_events.saturating_add(1);
        }
        let budget = self.memory_budget_value(proc_mem);
        serde_json::json!({
            "ok": true,
            "level": level,
            "action": action.label(),
            "uid_evicted": uid_evicted,
            "uid_remaining": self.uid_cache.len(),
            "push_pending": self.push_inbox.pending_len(),
            "budget": budget,
        })
        .to_string()
    }

    pub fn on_trim_memory_json(&mut self, level: i32, now_ms: u64) -> String {
        let proc_mem = read_proc_self_memory();
        self.on_trim_memory_with_proc(level, now_ms, proc_mem)
    }

    #[cfg(test)]
    pub fn active_profile(&self) -> PowerProfile {
        self.policy.profile
    }
}

fn global_state() -> &'static Mutex<MobileCoreState> {
    static STATE: OnceLock<Mutex<MobileCoreState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(MobileCoreState::default()))
}

fn lock_state() -> std::sync::MutexGuard<'static, MobileCoreState> {
    match global_state().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// 供 `vpn_state::poll_interval_ms` 处理 4 档规范名（保留旧 3 档历史精确值）。
pub(crate) fn four_tier_poll_interval_ms(mode: &str, busy: bool, busy_round: u32) -> Option<u64> {
    let normalized = mode.trim().to_ascii_lowercase();
    let profile = match normalized.as_str() {
        "ultra_save_leaf" => PowerProfile::UltraSaveLeaf,
        "balanced_smart" => PowerProfile::BalancedSmart,
        "always_on_mesh" => PowerProfile::AlwaysOnMesh,
        "on_demand_extreme" => PowerProfile::OnDemandExtreme,
        _ => return None,
    };
    let policy = MobilePowerPolicy::for_profile(profile);
    Some(if busy {
        policy.busy_status_poll_interval_ms(busy_round)
    } else {
        policy.idle_status_poll_interval_ms()
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeResolvePowerPolicy(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    let req = super::string(&mut env, &request_json);
    let out = lock_state().resolve_power_policy_json(&req);
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeOnPushEvent(
    mut env: JNIEnv,
    _class: JClass,
    event_json: JString,
) -> jstring {
    let raw = super::string(&mut env, &event_json);
    let out = lock_state().on_push_event_json(&raw);
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeDrainPushEvents(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = lock_state().drain_push_events_json();
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeUidCacheGet(
    env: JNIEnv,
    _class: JClass,
    uid: jint,
    now_ms: jlong,
) -> jstring {
    let hit = lock_state().uid_cache_get(uid, now_ms.max(0) as u64);
    match hit {
        Some(pkg) => env
            .new_string(pkg)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeUidCacheInsert(
    mut env: JNIEnv,
    _class: JClass,
    uid: jint,
    package_name: JString,
    now_ms: jlong,
) -> jboolean {
    let pkg = super::string(&mut env, &package_name);
    let inserted = lock_state().uid_cache_insert(uid, &pkg, now_ms.max(0) as u64);
    jboolean::from(inserted)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeUidCacheInvalidate(
    _env: JNIEnv,
    _class: JClass,
    uid: jint,
) {
    lock_state().uid_cache_invalidate(uid);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeUidCacheClear(
    _env: JNIEnv,
    _class: JClass,
) {
    lock_state().uid_cache_clear();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeUidCacheStats(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = lock_state().uid_cache_stats_json();
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeMemoryBudgetStatus(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = lock_state().memory_budget_status_json();
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeOnTrimMemory(
    env: JNIEnv,
    _class: JClass,
    level: jint,
    now_ms: jlong,
) -> jstring {
    let out = lock_state().on_trim_memory_json(level, now_ms.max(0) as u64);
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R409 F409-1, F409-2
    // covers: R410 F410-1
    #[test]
    fn shared_runtime_reuses_single_instance_across_threads() {
        let rt1 = shared_runtime().expect("shared runtime init");
        let rt2 = shared_runtime().expect("shared runtime reuse");
        assert!(std::ptr::eq(rt1, rt2));

        let mut handles = Vec::new();
        for idx in 0..4usize {
            handles.push(std::thread::spawn(move || {
                let rt = shared_runtime().unwrap();
                rt.block_on(async move {
                    tokio::task::yield_now().await;
                    idx * 2
                })
            }));
        }
        let sum: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(sum, 12);
    }

    // covers: R409 F409-2
    #[test]
    fn enforce_mobile_leaf_no_transit_persists_disabled_seed() {
        use nexus_sys::System;
        let dir =
            std::env::temp_dir().join(format!("nexus-android-leaf-transit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        enforce_mobile_leaf_no_transit(&dir).unwrap();

        let sys = nexus_sys_real::RealSystem::new(&dir).unwrap();
        let raw = sys
            .store_get(KEY_TRANSIT_LOCAL)
            .unwrap()
            .expect("transit-local-v1 must be persisted");
        let decoded: TransitLocalSeed = postcard::from_bytes(&raw).unwrap();
        assert!(!decoded.enabled, "Android leaf node must disable transit");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // covers: R409 F409-1, F409-2
    #[test]
    fn resolve_power_policy_auto_switch_and_fail_closed_invalid_input() {
        let mut state = MobileCoreState::default();

        // 1. 拔电 + 息屏 200s → UltraSaveLeaf
        let v: serde_json::Value = serde_json::from_str(&state.resolve_power_policy_json(
            r#"{"base_profile":"balanced_smart","auto_switch_enabled":true,"charging":false,"on_wifi":true,"screen_on":false,"screen_off_secs":200,"battery_pct":70}"#,
        ))
        .unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["profile"], "ultra_save_leaf");
        assert_eq!(v["legacy_power_mode"], "powersave");
        assert_eq!(v["node_role"], "leaf");
        assert_eq!(v["allow_transit"], false);
        assert_eq!(v["idle_poll_timers_enabled"], false);
        assert_eq!(v["max_idle_tls_handshakes_per_hour"], 0);
        assert_eq!(v["idle_status_poll_interval_ms"], 180_000);
        assert_eq!(state.active_profile(), PowerProfile::UltraSaveLeaf);

        // 2. 低电量 <= 20% → OnDemandExtreme
        let v: serde_json::Value =
            serde_json::from_str(&state.resolve_power_policy_json(r#"{"battery_pct":15}"#))
                .unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["profile"], "on_demand_extreme");
        assert_eq!(v["dormant_tunnel_when_idle"], true);
        assert_eq!(v["idle_status_poll_interval_ms"], 300_000);

        // 3. 非法档位 fail-closed 且不污染先前状态
        let bad: serde_json::Value = serde_json::from_str(
            &state.resolve_power_policy_json(r#"{"base_profile":"bogus_tier"}"#),
        )
        .unwrap();
        assert_eq!(bad["ok"], false);
        assert_eq!(state.active_profile(), PowerProfile::OnDemandExtreme);

        // 4. 非法 JSON fail-closed
        let bad_json: serde_json::Value =
            serde_json::from_str(&state.resolve_power_policy_json("{not-json")).unwrap();
        assert_eq!(bad_json["ok"], false);
    }

    // covers: R409 F409-2
    #[test]
    fn push_inbox_accepts_flat_and_envelope_and_dedups() {
        let mut state = MobileCoreState::default();
        let r1: serde_json::Value = serde_json::from_str(&state.on_push_event_json(
            r#"{"event_id":10,"kind":"peer_wake","peer_short_hex":"deadbeef"}"#,
        ))
        .unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["accepted"], true);
        assert_eq!(r1["pending"], 1);

        // 重复 event_id 幂等拒绝
        let r2: serde_json::Value = serde_json::from_str(&state.on_push_event_json(
            r#"{"event_id":10,"kind":"peer_wake","peer_short_hex":"deadbeef"}"#,
        ))
        .unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["accepted"], false);

        // 策略版本单调递增
        let r3: serde_json::Value = serde_json::from_str(
            &state.on_push_event_json(r#"{"event_id":11,"kind":"policy_revision","revision":5}"#),
        )
        .unwrap();
        assert_eq!(r3["accepted"], true);
        let r4: serde_json::Value = serde_json::from_str(
            &state.on_push_event_json(r#"{"event_id":12,"kind":"policy_revision","revision":4}"#),
        )
        .unwrap();
        assert_eq!(r4["accepted"], false);

        let drained: serde_json::Value =
            serde_json::from_str(&state.drain_push_events_json()).unwrap();
        assert_eq!(drained["ok"], true);
        assert_eq!(drained["count"], 2);
    }

    // covers: R410 F410-1
    #[test]
    fn uid_cache_and_memory_budget_trim_lifecycle() {
        let mut state = MobileCoreState::default();
        assert!(!state.uid_cache_insert(-1, "com.bad.uid", 1_000));
        assert!(!state.uid_cache_insert(10001, "   ", 1_000));
        assert!(state.uid_cache_insert(10001, "com.example.a", 1_000));
        assert_eq!(
            state.uid_cache_get(10001, 2_000).as_deref(),
            Some("com.example.a")
        );
        state.uid_cache_invalidate(10001);
        assert_eq!(state.uid_cache_get(10001, 2_001), None);

        // 填充 100 项，检验 /proc/self/status 解析与 onTrimMemory 裁剪
        for uid in 10100..10200 {
            assert!(state.uid_cache_insert(uid, &format!("com.app.p{uid}"), 5_000));
        }
        let sample = "Name:\tlink.bewith.nexus\nVmRSS:\t   78400 kB\nRssAnon:\t   14336 kB\nRssFile:\t   63800 kB\n";
        let proc_mem = parse_proc_status_memory(sample);
        assert_eq!(proc_mem.vm_rss_bytes, Some(78400 * 1024));
        assert_eq!(proc_mem.rss_anon_bytes, Some(14336 * 1024));
        assert_eq!(proc_mem.rss_file_bytes, Some(63800 * 1024));

        let budget = state.memory_budget_value(proc_mem);
        assert_eq!(budget["rss_available"], true);
        assert_eq!(budget["verdict"], "within_soft_budget");
        assert_eq!(budget["trim_recommended"], false);

        // TRIM_MEMORY_RUNNING_LOW (10) -> TrimModerate (target 64)
        let mod_trim: serde_json::Value =
            serde_json::from_str(&state.on_trim_memory_with_proc(10, 6_000, proc_mem)).unwrap();
        assert_eq!(mod_trim["action"], "trim_moderate");
        assert_eq!(mod_trim["uid_remaining"], 64);

        // TRIM_MEMORY_COMPLETE (80) -> TrimCritical (clear)
        let crit_trim: serde_json::Value =
            serde_json::from_str(&state.on_trim_memory_with_proc(80, 6_100, proc_mem)).unwrap();
        assert_eq!(crit_trim["action"], "trim_critical");
        assert_eq!(crit_trim["uid_remaining"], 0);
        assert_eq!(crit_trim["budget"]["trim_events"], 2);

        // 验证宿主机 Linux 实读 /proc/self/status 可用
        let live: serde_json::Value =
            serde_json::from_str(&state.memory_budget_status_json()).unwrap();
        assert_eq!(live["ok"], true);
        #[cfg(target_os = "linux")]
        assert_eq!(live["rss_available"], true);
    }

    // covers: R409 F409-1
    #[test]
    fn power_mode_bridge_preserves_legacy_and_maps_four_tiers() {
        assert_eq!(normalize_ctl_power_mode("ultra_save_leaf"), "powersave");
        assert_eq!(normalize_ctl_power_mode("on_demand_extreme"), "powersave");
        assert_eq!(normalize_ctl_power_mode("balanced_smart"), "balanced");
        assert_eq!(normalize_ctl_power_mode("always_on_mesh"), "realtime");
        assert!(!should_keep_cellular("ultra_save_leaf"));
        assert!(!should_keep_cellular("balanced_smart"));
        assert!(!should_keep_cellular("on_demand_extreme"));
        assert!(should_keep_cellular("always_on_mesh"));
        assert!(should_keep_cellular("realtime"));
    }
}
