//! 下拉快捷开关（R251，`docs/feature-points/android-quick-tile.md`）。
//!
//! 纯函数：外壳（`NexusTileService`）交来它知道的事实（VPN 服务状态、上次通知的状态与在线数、有没有 VPN 授权、
//! 是否锁屏），这里给出图块要显示的样子和点按时要做的事。图块的文字与常驻通知（R176）同源：都只说状态和台数，
//! 不含设备名，锁屏上也能显示。

use crate::vpn_state::State;
use serde::{Deserialize, Serialize};

/// 外壳里 VPN 服务的状态（`NexusVpnService.getVpnState()`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    #[default]
    Disconnected,
    Connecting,
    Connected,
}

/// 外壳知道的事实。字段缺失时按“没有”处理。
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct TileFacts {
    pub service: Service,
    /// 常驻通知上一次显示的状态（R147 `State`）；服务没在跑时没有。
    pub last_state: Option<State>,
    pub others: u32,
    pub online: u32,
    /// 已经有 VPN 授权（`VpnService.prepare()` 返回 null）。
    pub vpn_permission: bool,
    /// 手机锁着且设了锁屏密码（`isLocked() && isSecure()`）。
    pub locked: bool,
}

/// 图块的明暗：系统按它画高亮或灰色。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TileState {
    Active,
    Inactive,
}

/// 点按图块要做的事。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Click {
    /// 直接启动 VPN（已授权）。
    Start,
    /// 停止 VPN（连接中则取消）。
    Stop,
    /// 还没有 VPN 授权：打开授权页，同意后启动。
    Consent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TileView {
    pub state: TileState,
    pub label: String,
    /// 图块第二行（Android 10 起显示）。
    pub subtitle: String,
    /// 无障碍朗读：说清楚状态和点按会做什么。
    pub description: String,
    pub click: Click,
    /// 点按前要先解锁（`unlockAndRun`）：锁屏时不让人随手断开 VPN，也不在锁屏上弹授权页。
    pub unlock_first: bool,
}

/// 由事实得出图块的样子与点按动作。
pub fn tile_view(f: &TileFacts) -> TileView {
    let (state, subtitle, click) = match f.service {
        Service::Disconnected if !f.vpn_permission => (
            TileState::Inactive,
            "点按授权并连接".to_string(),
            Click::Consent,
        ),
        Service::Disconnected => (TileState::Inactive, "未连接".to_string(), Click::Start),
        Service::Connecting => (TileState::Active, "连接中…".to_string(), Click::Stop),
        Service::Connected => (TileState::Active, connected_subtitle(f), Click::Stop),
    };
    let unlock_first = f.locked && click != Click::Start;
    let action = match click {
        Click::Start => "点按连接",
        Click::Stop if f.service == Service::Connecting => "点按取消连接",
        Click::Stop => "点按断开",
        Click::Consent => "点按打开授权并连接",
    };
    TileView {
        state,
        label: "Nexus".to_string(),
        // 未授权时第二行本身就是动作，朗读时先说状态再说动作，不把同一句念两遍。
        description: format!(
            "Nexus 个人网络，{}，{action}",
            if click == Click::Consent {
                "未连接"
            } else {
                subtitle.as_str()
            }
        ),
        subtitle,
        click,
        unlock_first,
    }
}

fn connected_subtitle(f: &TileFacts) -> String {
    match f.last_state {
        Some(State::NotJoined) => "未入网 · 长按打开".to_string(),
        Some(State::Reconnecting) => "正在重连".to_string(),
        Some(State::Connecting) => "连接中…".to_string(),
        Some(State::Stopped) | None => "已连接".to_string(),
        Some(State::Connected) if f.others == 0 => "已连接".to_string(),
        Some(State::Connected) if f.online == 0 => "暂未看到其他设备在线".to_string(),
        Some(State::Connected) => format!("约 {} 台在线", f.online),
    }
}

/// JNI 入口用：事实 JSON → 图块 JSON。事实不合法时退回“未连接、点按打开授权”这种最保守的样子。
pub fn tile_view_json(facts: &str) -> String {
    let facts: TileFacts = serde_json::from_str(facts).unwrap_or_default();
    serde_json::to_string(&tile_view(&facts)).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    // covers: R251
    use super::*;

    fn facts(service: Service) -> TileFacts {
        TileFacts {
            service,
            vpn_permission: true,
            ..TileFacts::default()
        }
    }

    #[test]
    fn disconnected_with_permission_starts_directly_even_when_locked() {
        let mut f = facts(Service::Disconnected);
        let v = tile_view(&f);
        assert_eq!(
            (v.state, v.click, v.subtitle.as_str(), v.unlock_first),
            (TileState::Inactive, Click::Start, "未连接", false)
        );
        f.locked = true;
        assert!(!tile_view(&f).unlock_first, "连接不需要先解锁");
    }

    #[test]
    fn missing_permission_opens_consent_and_needs_unlock_on_lock_screen() {
        let mut f = TileFacts::default();
        let v = tile_view(&f);
        assert_eq!(
            (v.click, v.subtitle.as_str()),
            (Click::Consent, "点按授权并连接")
        );
        assert!(!v.unlock_first);
        f.locked = true;
        assert!(tile_view(&f).unlock_first);
    }

    #[test]
    fn running_tile_is_active_and_stops_but_needs_unlock_when_locked() {
        for service in [Service::Connecting, Service::Connected] {
            let mut f = facts(service);
            let v = tile_view(&f);
            assert_eq!(
                (v.state, v.click, v.unlock_first),
                (TileState::Active, Click::Stop, false)
            );
            f.locked = true;
            assert!(tile_view(&f).unlock_first, "锁屏时断开要先解锁");
        }
        assert_eq!(tile_view(&facts(Service::Connecting)).subtitle, "连接中…");
    }

    #[test]
    fn connected_subtitle_follows_notification_state_without_device_names() {
        let with = |state, others, online| {
            tile_view(&TileFacts {
                last_state: Some(state),
                others,
                online,
                ..facts(Service::Connected)
            })
            .subtitle
        };
        assert_eq!(with(State::Connected, 4, 3), "约 3 台在线");
        assert_eq!(with(State::Connected, 2, 0), "暂未看到其他设备在线");
        assert_eq!(with(State::Connected, 0, 0), "已连接");
        assert_eq!(with(State::NotJoined, 0, 0), "未入网 · 长按打开");
        assert_eq!(with(State::Reconnecting, 3, 0), "正在重连");
        assert_eq!(with(State::Connecting, 0, 0), "连接中…");
        assert_eq!(tile_view(&facts(Service::Connected)).subtitle, "已连接");
    }

    #[test]
    fn description_says_state_and_action() {
        let v = tile_view(&TileFacts {
            last_state: Some(State::Connected),
            others: 2,
            online: 2,
            ..facts(Service::Connected)
        });
        assert_eq!(v.description, "Nexus 个人网络，约 2 台在线，点按断开");
        assert_eq!(
            tile_view(&facts(Service::Connecting)).description,
            "Nexus 个人网络，连接中…，点按取消连接"
        );
        assert_eq!(v.label, "Nexus");
        assert_eq!(
            tile_view(&TileFacts::default()).description,
            "Nexus 个人网络，未连接，点按打开授权并连接"
        );
    }

    #[test]
    fn json_roundtrip_and_bad_input_falls_back_to_consent() {
        let out: serde_json::Value = serde_json::from_str(&tile_view_json(
            r#"{"service":"connected","last_state":"connected","others":3,"online":1,"vpn_permission":true,"locked":true}"#,
        ))
        .unwrap();
        assert_eq!(out["state"], "active");
        assert_eq!(out["click"], "stop");
        assert_eq!(out["subtitle"], "约 1 台在线");
        assert_eq!(out["unlock_first"], true);
        let bad: serde_json::Value = serde_json::from_str(&tile_view_json("not json")).unwrap();
        assert_eq!(bad["click"], "consent");
        assert_eq!(bad["state"], "inactive");
    }
}
