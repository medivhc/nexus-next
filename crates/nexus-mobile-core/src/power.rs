//! 移动端四档可配置事件驱动省电策略与场景自动切换机（R409 / F409-1, F409-2）。
//!
//! 彻底根治旧实现 9 大耗电源（1.5s TLS `/ping`、3s 全名册 JNI 审批轮询、10s ConfigSync、
//! 5s 周期打洞、Android 误开 Transit 等）。

use nexus_mesh_core::nat::PunchBudget;
use nexus_mesh_core::types::{NodeRole, PowerProfile};
use serde::{Deserialize, Serialize};

/// 某电源档位下的精确运行时策略约束（零高频轮询）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MobilePowerPolicy {
    pub profile: PowerProfile,
    /// 节点在 OSPF 拓扑中的角色（除显式 `AlwaysOnMesh` 外一律锁定 `Leaf`）。
    pub node_role: NodeRole,
    /// 是否允许对外承担 Transit / Relay 转发（移动端严格默认 `false`）。
    pub allow_transit: bool,
    /// 是否允许周期性高频轮询（1s–10s 定时器）：所有档位均为 `false`。
    pub idle_poll_timers_enabled: bool,
    /// 是否启用单一长连服务端 Push 通道替代轮询。
    pub use_single_push_channel: bool,
    /// 是否仅依赖系统推送（FCM/UnifiedPush）唤醒入站并释放空闲隧道 Socket。
    pub dormant_tunnel_when_idle: bool,
    /// 仅在产生真实目标流量时按需触发 P2P 打洞（Lazy Punch）。
    pub lazy_p2p_punch_on_traffic: bool,
    /// 息屏后是否暂停后台 url-test 与非必要探测。
    pub pause_probes_when_screen_off: bool,
    /// 自适应 NAT 保活心跳范围 `(min_secs, max_secs)`；`(0, 0)` 表示空闲完全休眠。
    pub nat_keepalive_range_secs: (u32, u32),
    /// 空闲后台唤醒频率上限（次/分钟）。
    pub max_idle_wakeups_per_min: f32,
    /// 空闲新建 TLS 握手上限（次/小时，严格 `= 0`）。
    pub max_idle_tls_handshakes_per_hour: u32,
}

impl MobilePowerPolicy {
    pub fn for_profile(profile: PowerProfile) -> Self {
        match profile {
            PowerProfile::UltraSaveLeaf => Self {
                profile,
                node_role: NodeRole::Leaf,
                allow_transit: false,
                idle_poll_timers_enabled: false,
                use_single_push_channel: true,
                dormant_tunnel_when_idle: false,
                lazy_p2p_punch_on_traffic: true,
                pause_probes_when_screen_off: true,
                nat_keepalive_range_secs: (45, 180),
                max_idle_wakeups_per_min: 1.0,
                max_idle_tls_handshakes_per_hour: 0,
            },
            PowerProfile::BalancedSmart => Self {
                profile,
                node_role: NodeRole::Leaf,
                allow_transit: false,
                idle_poll_timers_enabled: false,
                use_single_push_channel: true,
                dormant_tunnel_when_idle: false,
                lazy_p2p_punch_on_traffic: true,
                pause_probes_when_screen_off: true,
                nat_keepalive_range_secs: (30, 90),
                max_idle_wakeups_per_min: 2.0,
                max_idle_tls_handshakes_per_hour: 0,
            },
            PowerProfile::AlwaysOnMesh => Self {
                profile,
                node_role: NodeRole::Leaf,
                allow_transit: false,
                idle_poll_timers_enabled: false,
                use_single_push_channel: true,
                dormant_tunnel_when_idle: false,
                lazy_p2p_punch_on_traffic: false,
                pause_probes_when_screen_off: false,
                nat_keepalive_range_secs: (20, 45),
                max_idle_wakeups_per_min: 4.0,
                max_idle_tls_handshakes_per_hour: 0,
            },
            PowerProfile::OnDemandExtreme => Self {
                profile,
                node_role: NodeRole::Leaf,
                allow_transit: false,
                idle_poll_timers_enabled: false,
                use_single_push_channel: false,
                dormant_tunnel_when_idle: true,
                lazy_p2p_punch_on_traffic: true,
                pause_probes_when_screen_off: true,
                nat_keepalive_range_secs: (0, 0),
                max_idle_wakeups_per_min: 0.2,
                max_idle_tls_handshakes_per_hour: 0,
            },
        }
    }

    pub fn punch_budget(&self) -> PunchBudget {
        PunchBudget::for_power_profile(self.profile)
    }
}

/// 设备当前环境状态快照（由 Android/iOS 原生事件回调注入，无轮询）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEnvironment {
    pub charging: bool,
    pub on_wifi: bool,
    pub screen_on: bool,
    /// 连续息屏时长（秒）。
    pub screen_off_secs: u32,
    /// 当前剩余电量百分比（0..=100）。
    pub battery_pct: u8,
}

/// 自动电源档位切换配置（用户可固定档位或启用场景自动切换）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPowerRules {
    pub base_profile: PowerProfile,
    pub auto_switch_enabled: bool,
    /// 充电且 Wi-Fi 时自动提升至的档位。
    pub charging_wifi_profile: PowerProfile,
    /// 拔电且息屏超过此秒数时降档至 `UltraSaveLeaf`（默认 180s）。
    pub screen_off_quiesce_secs: u32,
    /// 拔电且电量低于此百分比时自动切入 `OnDemandExtreme`（默认 20%）。
    pub low_battery_pct: u8,
}

impl Default for AutoPowerRules {
    fn default() -> Self {
        Self {
            base_profile: PowerProfile::UltraSaveLeaf,
            auto_switch_enabled: true,
            charging_wifi_profile: PowerProfile::BalancedSmart,
            screen_off_quiesce_secs: 180,
            low_battery_pct: 20,
        }
    }
}

/// 纯函数：根据用户档位配置与设备环境计算当前生效的 `MobilePowerPolicy`。
pub fn resolve_effective_policy(
    rules: AutoPowerRules,
    env: DeviceEnvironment,
) -> MobilePowerPolicy {
    let profile = if !rules.auto_switch_enabled {
        rules.base_profile
    } else if env.charging && env.on_wifi {
        rules.charging_wifi_profile
    } else if !env.charging && env.battery_pct <= rules.low_battery_pct {
        PowerProfile::OnDemandExtreme
    } else if !env.charging
        && !env.screen_on
        && env.screen_off_secs >= rules.screen_off_quiesce_secs
    {
        PowerProfile::UltraSaveLeaf
    } else {
        rules.base_profile
    };
    MobilePowerPolicy::for_profile(profile)
}
