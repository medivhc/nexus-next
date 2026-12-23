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
    /// 空闲状态下的最小健康/路径探测间隔（秒）。
    pub idle_probe_interval_secs: u64,
    /// 是否允许交互流量多路径冗余发送。
    pub allow_multipath_redundancy: bool,
    /// Android 前台通知/状态本地缓存轮询间隔（毫秒，R270）：只读缓存，不探测名册。
    pub status_poll_interval_ms: u64,
    /// 连接中/重连中状态轮询的起始间隔（毫秒，R270）。
    pub busy_poll_base_ms: u64,
    /// 连接中/重连中状态轮询退避的上限（毫秒，R270）：不能永远停在 5 秒。
    pub busy_poll_max_ms: u64,
}

/// 连接中/重连中状态轮询间隔（R270）：第 `round` 轮起按 2 倍退避，封顶 `max_ms`。
pub fn busy_poll_interval_ms(base_ms: u64, max_ms: u64, round: u32) -> u64 {
    base_ms.saturating_mul(1u64 << round.min(16)).min(max_ms)
}

impl PowerPolicy {
    pub const fn for_mode(mode: PowerMode) -> Self {
        match mode {
            PowerMode::Balanced => Self {
                mode,
                keep_cellular_with_wifi: false,
                idle_probe_interval_secs: 60,
                allow_multipath_redundancy: false,
                status_poll_interval_ms: 60_000,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 60_000,
            },
            PowerMode::PowerSave => Self {
                mode,
                keep_cellular_with_wifi: false,
                idle_probe_interval_secs: 180,
                allow_multipath_redundancy: false,
                status_poll_interval_ms: 180_000,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 120_000,
            },
            PowerMode::Realtime => Self {
                mode,
                keep_cellular_with_wifi: true,
                idle_probe_interval_secs: 15,
                allow_multipath_redundancy: true,
                status_poll_interval_ms: 10_000,
                busy_poll_base_ms: 5_000,
                busy_poll_max_ms: 30_000,
            },
        }
    }
}
