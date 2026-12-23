//! 电源模式与移动端蜂窝保活策略（N2）。
//!
//! 解决 Android 默认 `multipath=true` 持续拉起蜂窝电台的耗电问题：
//! `Balanced`（默认）和 `PowerSave` 不主动维持蜂窝链路，仅 `Realtime` 显式开启。

use serde::{Deserialize, Serialize};

/// 设备的网络功耗模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerMode {
    /// 默认平衡模式：不主动在有 Wi-Fi 时保持蜂窝在线，按需探测。
    #[default]
    Balanced,
    /// 省电模式：更长探测间隔，不主动保持蜂窝，不启用冗余发包。
    PowerSave,
    /// 实时多路径模式：显式请求蜂窝在线并允许交互冗余与快速故障接管。
    Realtime,
}

impl PowerMode {
    /// 解析外部传入的模式字符串；未知值安全回退到 `Balanced`。
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "powersave" | "power_save" | "idle" | "low_power" => Self::PowerSave,
            "realtime" | "real_time" | "performance" | "multipath" => Self::Realtime,
            _ => Self::Balanced,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::PowerSave => "powersave",
            Self::Realtime => "realtime",
        }
    }
}

/// 由电源模式派生的确定性执行参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerPolicy {
    pub mode: PowerMode,
    /// 在 Wi-Fi 可用时是否额外向系统请求保持蜂窝网络活跃。
    pub keep_cellular_with_wifi: bool,
    /// 移动端传输层单条路径心跳间隔（秒，R281）：由 `nexus-fabric-iroh` 的端点配置真正消费。
    ///
    /// NAT 保活取舍：蜂窝 CGNAT / 家用 Wi-Fi NAT 的 UDP 映射常见空闲上限约 30–60 秒；
    /// 平衡档 25 秒低于常见 30 秒下限，避免把直连 UDP 路径睡丢。省电档 60 秒有意超过
    /// 常见映射超时——直连路径可能失效重建，但中继（TLS/TCP）路径仍可存活，以更少
    /// 唤醒换更省电。实时档保持 1 秒短心跳，维持多路径快速故障接管。
    /// 传输层（iroh 端点）不能按 direct/relay 分开设置心跳，因此所有路径统一用本档位；
    /// 中继本可更长，但统一档位避免两套参数与路径类型判定漂移。
    pub path_keep_alive_secs: u64,
    /// 移动端单条路径空闲超时（秒，R281）：与心跳成比例（5x），保证心跳间隔内路径不会被误弃。
    pub path_idle_timeout_secs: u64,
    /// 移动端连接级 QUIC keepalive（秒，R281）：必须小于两端协商后的连接空闲超时。
    pub connection_keep_alive_secs: u64,
    /// 移动端连接级最大空闲超时（秒，R281）：与连接级心跳成比例；与旧端协商时取较小值。
    pub connection_idle_timeout_secs: u64,
    /// 是否允许交互流量多路径冗余发送。
    pub allow_multipath_redundancy: bool,
    /// Android 前台通知/状态本地缓存轮询间隔（毫秒，R281）：只读缓存，不探测名册。
    pub status_poll_interval_ms: u64,
    /// 连接中/重连中状态轮询的起始间隔（毫秒，R281）。
    pub busy_poll_base_ms: u64,
    /// 连接中/重连中状态轮询退避的上限（毫秒，R281）：不能永远停在 5 秒。
    pub busy_poll_max_ms: u64,
    /// 后台主动探测连续失败的起始退避（秒，R281）：15s 起翻倍、封顶 5min。
    pub probe_backoff_base_secs: u64,
    /// 后台主动探测退避上限（秒，R281）。
    pub probe_backoff_max_secs: u64,
    /// 移动端自动转接 tick 周期（毫秒，R281）：平衡 30s、省电 90s、实时 5s；
    /// 桌面/服务器默认保持 5s，确保 R252 收益门与 make-before-break 评估不因降频误过期。
    pub transit_auto_period_ms: u64,
}

/// 连接中/重连中状态轮询间隔（R281）：第 `round` 轮起按 2 倍退避，封顶 `max_ms`。
pub fn busy_poll_interval_ms(base_ms: u64, max_ms: u64, round: u32) -> u64 {
    base_ms.saturating_mul(1u64 << round.min(16)).min(max_ms)
}

/// 后台主动探测连续 `failures` 次失败后的退避秒数（R281）：15s、30s、60s… 封顶 5min。
/// 成功通信或入站联系后由调用方清零；显式用户命令不走此退避。
pub fn probe_backoff_secs(failures: u32, base_secs: u64, max_secs: u64) -> u64 {
    if failures == 0 {
        return 0;
    }
    base_secs.saturating_mul(1u64 << (failures - 1).min(16)).min(max_secs)
}

impl PowerPolicy {
    pub const fn for_mode(mode: PowerMode) -> Self {
        match mode {
            PowerMode::Balanced => Self {
                mode,
                keep_cellular_with_wifi: false,
                path_keep_alive_secs: 25,
                path_idle_timeout_secs: 125,
                connection_keep_alive_secs: 25,
                connection_idle_timeout_secs: 125,
                allow_multipath_redundancy: false,
                status_poll_interval_ms: 60_000,
                probe_backoff_base_secs: 15,
                probe_backoff_max_secs: 300,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 60_000,
                transit_auto_period_ms: 30_000,
            },
            PowerMode::PowerSave => Self {
                mode,
                keep_cellular_with_wifi: false,
                path_keep_alive_secs: 60,
                path_idle_timeout_secs: 300,
                connection_keep_alive_secs: 60,
                connection_idle_timeout_secs: 300,
                allow_multipath_redundancy: false,
                status_poll_interval_ms: 180_000,
                probe_backoff_base_secs: 15,
                probe_backoff_max_secs: 300,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 120_000,
                transit_auto_period_ms: 90_000,
            },
            PowerMode::Realtime => Self {
                mode,
                keep_cellular_with_wifi: true,
                path_keep_alive_secs: 1,
                path_idle_timeout_secs: 5,
                connection_keep_alive_secs: 5,
                connection_idle_timeout_secs: 30,
                allow_multipath_redundancy: true,
                status_poll_interval_ms: 10_000,
                probe_backoff_base_secs: 15,
                probe_backoff_max_secs: 300,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 30_000,
                transit_auto_period_ms: 5_000,
            },
        }
    }

    /// 桌面/服务器默认行为（R281 边界）：保持现有 1s 路径心跳、5s 路径空闲、5s/30s 连接级参数；
    /// 不因移动端电源模式改动而变化。
    pub const fn desktop_default() -> Self {
        Self {
            mode: PowerMode::Balanced,
            keep_cellular_with_wifi: false,
            path_keep_alive_secs: 1,
            path_idle_timeout_secs: 5,
            connection_keep_alive_secs: 5,
            connection_idle_timeout_secs: 30,
            allow_multipath_redundancy: false,
            status_poll_interval_ms: 60_000,
            busy_poll_base_ms: 5_000,
            busy_poll_max_ms: 60_000,
            probe_backoff_base_secs: 15,
            probe_backoff_max_secs: 300,
            transit_auto_period_ms: 5_000,
        }
    }
}
