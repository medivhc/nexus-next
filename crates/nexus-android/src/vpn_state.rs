//! Android VPN 的真实连接状态与自动恢复（R147，`docs/feature-points/android-vpn-state.md`）。
//!
//! 这里只有纯函数：外壳（`NexusVpnService`）交来它知道的事实，核心给出运行时与控制套接字上看到的事实，
//! 合成前台通知要显示的状态、断连提醒、下一次刷新的间隔，以及要不要按退避重启核心运行时。
//! Java 一侧只负责收集事实、显示结果、执行动作。

use serde::{Deserialize, Serialize};

/// 本次刷新的原因（外壳给出）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// 周期刷新。
    #[default]
    Tick,
    /// 刚建立 VPN。
    Start,
    /// 系统网络有变化，但可用与否没变。
    NetworkChanged,
    /// 从没有可用网络变为有（网络恢复或切到新网络）。
    NetworkAvailable,
}

/// 外壳知道的事实。字段缺失时取默认值（都按“没有”处理）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ShellFacts {
    /// 用户在应用里开着 VPN（`VPN_ENABLED`）。
    pub user_enabled: bool,
    /// VPN 网卡已建立（`VpnService.establish()` 成功且没有被释放）。
    pub service_active: bool,
    /// 系统里有可用的非 VPN 网络。
    pub has_network: bool,
    /// 启用了本地代理引擎（R142）。
    pub proxy_engine: bool,
    /// 受管 VPN 接管范围正在生效（R125）：失败时由它自己的恢复流程处理，这里不插手。
    pub managed_activating: bool,
    /// 已经连续重启核心运行时的次数。
    pub attempt: u32,
    /// 上一次显示的状态。
    pub prev_state: Option<State>,
    pub trigger: Trigger,
    /// 电源模式（R104）：balanced / powersave / realtime。
    pub power_mode: String,
}

/// 核心运行时（`nexus` 线程）的状况。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Runtime {
    /// 没有在运行，也没有异常退出的记录。
    Idle,
    Running,
    /// 已经要求停止，正在退出。
    Stopping,
    /// 没有被要求停止就退出了。
    Exited { error: String },
}

impl Runtime {
    pub fn label(&self) -> &'static str {
        match self {
            Runtime::Idle => "idle",
            Runtime::Running => "running",
            Runtime::Stopping => "stopping",
            Runtime::Exited { .. } => "exited",
        }
    }

    fn alive(&self) -> bool {
        matches!(self, Runtime::Running | Runtime::Stopping)
    }
}

/// 由运行时的停止句柄推出运行时状况：句柄在且信号还没发出是在跑；句柄在但信号已发出是在停；
/// 句柄不在时看有没有异常退出的记录。
pub fn runtime_from(handle_present: bool, signal_pending: bool, last_exit: Option<&str>) -> Runtime {
    match (handle_present, signal_pending, last_exit) {
        (true, true, _) => Runtime::Running,
        (true, false, _) => Runtime::Stopping,
        (false, _, Some(error)) => Runtime::Exited { error: error.to_string() },
        (false, _, None) => Runtime::Idle,
    }
}

/// 控制套接字上看到的核心。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Core {
    /// 连不上（核心还没起来或卡住）。
    Unreachable,
    /// 本机还没加入网络。
    NotJoined,
    /// 已入网：其他设备数、在线的其他设备数、在线设备里直连与经中继的各几台。
    Joined { others: u32, online: u32, direct: u32, relay: u32 },
    /// 核心报错。
    Failed(String),
}

/// 由 `List` 的结果得出核心事实（只读，不会生成加入码）。
pub fn core_from_entries(entries: &[nexus_wire::ListEntry]) -> Core {
    if !entries.iter().any(|e| e.is_self && e.report.role.is_some()) {
        return Core::NotJoined;
    }
    let (mut others, mut online, mut direct, mut relay) = (0, 0, 0, 0);
    for e in entries.iter().filter(|e| !e.is_self) {
        others += 1;
        if !e.report.online {
            continue;
        }
        online += 1;
        match e.report.path {
            Some(nexus_core_proto::PathKind::Direct) => direct += 1,
            Some(nexus_core_proto::PathKind::Relay) => relay += 1,
            None => {}
        }
    }
    Core::Joined { others, online, direct, relay }
}

/// 通知上显示的状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Stopped,
    Connecting,
    NotJoined,
    Connected,
    Reconnecting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    Info,
    Warn,
}

/// 外壳要执行的恢复动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    None,
    /// 没有可用网络：等网络回来再重启，不消耗重试次数。
    WaitNetwork,
    /// 过 `delay_ms` 毫秒后重启核心运行时（VPN 网卡保留）。
    Restart { delay_ms: u64 },
}

/// 网络刚恢复时的重试延迟。
pub const NETWORK_BACK_DELAY_MS: u64 = 500;
/// 退避的底和上限。
pub const BACKOFF_BASE_MS: u64 = 1_000;
pub const BACKOFF_MAX_MS: u64 = 60_000;

/// 第 `attempt` 次（从 0 起）重启前的等待：1、2、4…秒，最多 60 秒。
pub fn backoff_delay_ms(attempt: u32) -> u64 {
    // 2^6 秒已超过上限，更大的次数不必再算。
    BACKOFF_BASE_MS.saturating_mul(1u64 << attempt.min(6)).min(BACKOFF_MAX_MS)
}

/// 要不要重启核心运行时。
pub fn reconnect_action(facts: &ShellFacts, runtime: &Runtime) -> Action {
    if !facts.user_enabled || !facts.service_active || facts.managed_activating || runtime.alive() {
        return Action::None;
    }
    if !facts.has_network {
        return Action::WaitNetwork;
    }
    let delay_ms = if facts.trigger == Trigger::NetworkAvailable {
        NETWORK_BACK_DELAY_MS
    } else {
        backoff_delay_ms(facts.attempt)
    };
    Action::Restart { delay_ms }
}

/// 合成通知上的状态。
pub fn classify(facts: &ShellFacts, runtime: &Runtime, core: &Core) -> State {
    if !facts.service_active {
        return State::Stopped;
    }
    if !runtime.alive() || !facts.has_network {
        return State::Reconnecting;
    }
    match (runtime, core) {
        (Runtime::Stopping, _) | (_, Core::Unreachable | Core::Failed(_)) => State::Connecting,
        (_, Core::NotJoined) => State::NotJoined,
        (_, Core::Joined { .. }) => State::Connected,
    }
}

/// 从已连接变为断开重连时提醒一次。
pub fn should_alert(prev: Option<State>, next: State) -> bool {
    prev == Some(State::Connected) && next == State::Reconnecting
}

/// 下一次刷新的间隔：连接中/重连中 5 秒；其余按电源模式，实时 10 秒、平衡 15 秒、省电 30 秒。
pub fn poll_interval_ms(state: State, power_mode: &str) -> u64 {
    match state {
        State::Connecting | State::Reconnecting => 5_000,
        _ => match power_mode.trim() {
            "realtime" => 10_000,
            "powersave" => 30_000,
            _ => 15_000,
        },
    }
}

/// 通知的内容与外壳要做的事。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusView {
    pub ok: bool,
    pub state: State,
    pub level: Level,
    pub title: String,
    pub text: String,
    /// 要另发一条断连提醒。
    pub alert: bool,
    /// 提醒的文字（`alert` 为真时有）。
    pub alert_text: Option<String>,
    pub action: Action,
    pub next_poll_ms: u64,
    pub runtime: &'static str,
    pub others: u32,
    pub online: u32,
    pub direct: u32,
    pub relay: u32,
}

/// 由外壳与核心的事实得出通知内容和动作。
pub fn view(facts: &ShellFacts, runtime: &Runtime, core: &Core) -> StatusView {
    let state = classify(facts, runtime, core);
    let action = reconnect_action(facts, runtime);
    let (others, online, direct, relay) = match core {
        Core::Joined { others, online, direct, relay } => (*others, *online, *direct, *relay),
        _ => (0, 0, 0, 0),
    };
    let (level, mut text) = match state {
        State::Stopped => (Level::Info, "VPN 已停止".to_string()),
        State::Connecting => (Level::Info, "正在连接…".to_string()),
        State::NotJoined => (Level::Warn, "未入网 · 打开 Nexus 用加入码加入网络".to_string()),
        State::Reconnecting if !facts.has_network => (Level::Warn, "没有可用网络，等待网络恢复".to_string()),
        State::Reconnecting => {
            let when = match action {
                Action::Restart { delay_ms } if delay_ms >= 1_000 => format!("{} 秒后", delay_ms / 1_000),
                _ => "马上重试".to_string(),
            };
            (Level::Warn, format!("连接已断开，正在重连（第 {} 次，{when}）", facts.attempt.saturating_add(1)))
        }
        State::Connected if others == 0 => (Level::Ok, "已连接 · 网络里暂无其他设备".to_string()),
        State::Connected if online == 0 => (Level::Info, format!("已入网 · 其他 {others} 台设备均不在线")),
        State::Connected => {
            let paths: Vec<String> = [("直连", direct), ("中继", relay)]
                .iter()
                .filter(|(_, n)| *n > 0)
                .map(|(label, n)| format!("{label} {n}"))
                .collect();
            let mut text = format!("已连接 · {online}/{others} 台设备在线");
            if !paths.is_empty() {
                text.push_str(&format!("（{}）", paths.join(" · ")));
            }
            (Level::Ok, text)
        }
    };
    if facts.proxy_engine && state != State::Stopped {
        text.push_str(" · 本地代理引擎托管中");
    }
    let alert = should_alert(facts.prev_state, state);
    // 提醒的第一行用用户的话说清楚发生了什么、Nexus 在做什么；技术原因（截断、只取第一行）放第二行。
    let alert_text = alert.then(|| {
        if !facts.has_network {
            return "手机现在没有可用网络，Nexus 会在网络恢复后自动重新连接。".to_string();
        }
        let when = match action {
            Action::Restart { delay_ms } if delay_ms >= 1_000 => format!("{} 秒后", delay_ms / 1_000),
            _ => "马上重试".to_string(),
        };
        let mut text = format!("与个人网络的连接中断了，Nexus 正在自动重连（{when}）。重连期间流量暂停，不会绕过 VPN。");
        if let Runtime::Exited { error } = runtime {
            let first = error.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            if !first.is_empty() {
                text.push_str("\n详情：");
                text.push_str(&short(first, 60));
            }
        }
        text
    });
    StatusView {
        ok: true,
        state,
        level,
        title: "Nexus".into(),
        text,
        alert,
        alert_text,
        action,
        next_poll_ms: poll_interval_ms(state, &facts.power_mode),
        runtime: runtime.label(),
        others,
        online,
        direct,
        relay,
    }
}

/// 状态变化时记进诊断日志（R174）的字段：从哪个状态到哪个状态、为什么（运行时、核心、网络、触发、要做的恢复动作）。
pub fn transition_fields(facts: &ShellFacts, runtime: &Runtime, core: &Core, view: &StatusView) -> serde_json::Value {
    let core_text = match core {
        Core::Unreachable => "控制套接字连不上".to_string(),
        Core::NotJoined => "未入网".to_string(),
        Core::Joined { others, online, direct, relay } => format!("其他 {others} 台，在线 {online}（直连 {direct}，中继 {relay}）"),
        Core::Failed(e) => format!("核心报错：{e}"),
    };
    serde_json::json!({
        "from": facts.prev_state,
        "to": view.state,
        "runtime": runtime.label(),
        "exit_error": match runtime { Runtime::Exited { error } => Some(error.as_str()), _ => None },
        "core": core_text,
        "has_network": facts.has_network,
        "service_active": facts.service_active,
        "trigger": facts.trigger,
        "attempt": facts.attempt,
        "action": view.action,
        "text": view.text,
    })
}

/// 最多 `max` 个字符，超出时以省略号结尾。
fn short(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// 服务被拉起的方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartTrigger {
    /// 应用里点启动或 `.Automation`。
    User,
    /// 系统 Always-on VPN（以 `android.net.VpnService` 动作拉起）。
    AlwaysOn,
    /// `START_STICKY`：进程被杀后系统重建，intent 为空。
    Sticky,
    /// 开机广播。
    Boot,
    /// 应用升级后（`MY_PACKAGE_REPLACED`）：升级会结束原进程和 VPN，规则与开机相同。
    Upgrade,
}

impl StartTrigger {
    pub fn parse(text: &str) -> Option<StartTrigger> {
        match text.trim() {
            "user" => Some(StartTrigger::User),
            "always_on" => Some(StartTrigger::AlwaysOn),
            "sticky" => Some(StartTrigger::Sticky),
            "boot" => Some(StartTrigger::Boot),
            "upgrade" => Some(StartTrigger::Upgrade),
            _ => None,
        }
    }
}

/// 要不要自动启动 VPN。`pref` 是 `VPN_ENABLED` 偏好：没写过时为 `None`。
/// 用户启动和系统 Always-on 总是启动；粘性重启只在用户明确停用后不启动（保持原有行为）；
/// 开机和应用升级后只在用户上次开着 VPN 时启动。
pub fn should_auto_start(trigger: StartTrigger, pref: Option<bool>) -> bool {
    match trigger {
        StartTrigger::User | StartTrigger::AlwaysOn => true,
        StartTrigger::Sticky => pref != Some(false),
        StartTrigger::Boot | StartTrigger::Upgrade => pref == Some(true),
    }
}

#[cfg(test)]
mod tests {
    // covers: R147
    use super::*;
    use nexus_core_proto::roster::DeviceRole;
    use nexus_core_proto::{NodeId, PathKind};
    use nexus_wire::{ListEntry, StatusReport};

    fn facts() -> ShellFacts {
        ShellFacts {
            user_enabled: true,
            service_active: true,
            has_network: true,
            power_mode: "balanced".into(),
            ..ShellFacts::default()
        }
    }

    fn exited() -> Runtime {
        Runtime::Exited { error: "网卡：Bad file descriptor".into() }
    }

    fn joined(others: u32, online: u32, direct: u32, relay: u32) -> Core {
        Core::Joined { others, online, direct, relay }
    }

    fn entry(name: &str, is_self: bool, online: bool, path: Option<PathKind>, role: Option<DeviceRole>) -> ListEntry {
        ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: NodeId([name.len() as u8; 32]),
                info: None,
                online,
                rtt_ms: None,
                path,
                role,
                profile: None,
            },
            is_self,
        }
    }

    // FP-R147-01：通知文字反映真实状态
    #[test]
    fn state_follows_shell_and_core_facts() {
        let running = Runtime::Running;
        // 网卡没建立：已停止，不管核心怎样。
        let stopped = ShellFacts { service_active: false, ..facts() };
        assert_eq!(classify(&stopped, &running, &joined(2, 2, 2, 0)), State::Stopped);
        // 运行时退出或没在跑：断开重连中。
        assert_eq!(classify(&facts(), &exited(), &Core::Unreachable), State::Reconnecting);
        assert_eq!(classify(&facts(), &Runtime::Idle, &Core::Unreachable), State::Reconnecting);
        // 没有可用网络：断开重连中，即使核心还说已入网。
        let offline = ShellFacts { has_network: false, ..facts() };
        assert_eq!(classify(&offline, &running, &joined(1, 1, 1, 0)), State::Reconnecting);
        // 运行时在停（受管重建）、核心连不上或报错：连接中。
        assert_eq!(classify(&facts(), &Runtime::Stopping, &Core::Unreachable), State::Connecting);
        assert_eq!(classify(&facts(), &running, &Core::Unreachable), State::Connecting);
        assert_eq!(classify(&facts(), &running, &Core::Failed("x".into())), State::Connecting);
        // 未入网 / 已入网。
        assert_eq!(classify(&facts(), &running, &Core::NotJoined), State::NotJoined);
        assert_eq!(classify(&facts(), &running, &joined(0, 0, 0, 0)), State::Connected);
        assert_eq!(classify(&facts(), &running, &joined(3, 0, 0, 0)), State::Connected);
    }

    #[test]
    fn notification_text_never_claims_connected_otherwise() {
        let cases = [
            (ShellFacts { service_active: false, ..facts() }, Runtime::Idle, Core::Unreachable),
            (facts(), exited(), Core::Unreachable),
            (ShellFacts { has_network: false, ..facts() }, Runtime::Running, joined(1, 1, 1, 0)),
            (facts(), Runtime::Running, Core::Unreachable),
            (facts(), Runtime::Stopping, Core::Unreachable),
            (facts(), Runtime::Running, Core::NotJoined),
            (facts(), Runtime::Running, Core::Failed("核心坏了".into())),
        ];
        for (f, r, c) in cases {
            let v = view(&f, &r, &c);
            assert_ne!(v.state, State::Connected);
            assert!(!v.text.contains("已连接"), "{v:?}");
            assert_eq!(v.title, "Nexus");
            assert!(v.ok);
        }
        let v = view(&ShellFacts { service_active: false, ..facts() }, &Runtime::Idle, &Core::Unreachable);
        assert_eq!((v.state, v.level, v.text.as_str()), (State::Stopped, Level::Info, "VPN 已停止"));
        let v = view(&facts(), &Runtime::Running, &Core::Unreachable);
        assert_eq!((v.state, v.level, v.text.as_str()), (State::Connecting, Level::Info, "正在连接…"));
        let v = view(&facts(), &Runtime::Running, &Core::NotJoined);
        assert_eq!((v.state, v.level), (State::NotJoined, Level::Warn));
        assert_eq!(v.text, "未入网 · 打开 Nexus 用加入码加入网络");
        let v = view(&ShellFacts { has_network: false, ..facts() }, &Runtime::Running, &Core::Unreachable);
        assert_eq!((v.state, v.level), (State::Reconnecting, Level::Warn));
        assert_eq!(v.text, "没有可用网络，等待网络恢复");
        let v = view(&ShellFacts { attempt: 1, ..facts() }, &exited(), &Core::Unreachable);
        assert_eq!(v.text, "连接已断开，正在重连（第 2 次，2 秒后）");
        let v = view(&ShellFacts { trigger: Trigger::NetworkAvailable, ..facts() }, &exited(), &Core::Unreachable);
        assert_eq!(v.text, "连接已断开，正在重连（第 1 次，马上重试）");
    }

    #[test]
    fn connected_text_counts_devices_and_paths() {
        let v = view(&facts(), &Runtime::Running, &joined(3, 2, 1, 1));
        assert_eq!((v.state, v.level), (State::Connected, Level::Ok));
        assert_eq!(v.text, "已连接 · 2/3 台设备在线（直连 1 · 中继 1）");
        assert_eq!((v.others, v.online, v.direct, v.relay), (3, 2, 1, 1));
        let v = view(&facts(), &Runtime::Running, &joined(1, 1, 1, 0));
        assert_eq!(v.text, "已连接 · 1/1 台设备在线（直连 1）");
        let v = view(&facts(), &Runtime::Running, &joined(2, 1, 0, 1));
        assert_eq!(v.text, "已连接 · 1/2 台设备在线（中继 1）");
        let v = view(&facts(), &Runtime::Running, &joined(0, 0, 0, 0));
        assert_eq!((v.level, v.text.as_str()), (Level::Ok, "已连接 · 网络里暂无其他设备"));
        let v = view(&facts(), &Runtime::Running, &joined(3, 0, 0, 0));
        assert_eq!((v.level, v.text.as_str()), (Level::Info, "已入网 · 其他 3 台设备均不在线"));
        // R142/R143 的本地代理引擎提示保留。
        let v = view(&ShellFacts { proxy_engine: true, ..facts() }, &Runtime::Running, &joined(1, 1, 0, 1));
        assert_eq!(v.text, "已连接 · 1/1 台设备在线（中继 1） · 本地代理引擎托管中");
        let v = view(&ShellFacts { proxy_engine: true, ..facts() }, &Runtime::Running, &Core::NotJoined);
        assert!(v.text.ends_with(" · 本地代理引擎托管中"), "{v:?}");
    }

    #[test]
    fn core_facts_come_from_the_device_list() {
        assert_eq!(core_from_entries(&[]), Core::NotJoined);
        // 自己不在名册（还没批准）：未入网。
        assert_eq!(core_from_entries(&[entry("phone", true, true, None, None)]), Core::NotJoined);
        let list = [
            entry("phone", true, true, None, Some(DeviceRole::Member)),
            entry("home", false, true, Some(PathKind::Direct), Some(DeviceRole::Admin)),
            entry("laptop", false, true, Some(PathKind::Relay), Some(DeviceRole::Member)),
            entry("nas", false, true, None, Some(DeviceRole::Member)),
            entry("vps", false, false, Some(PathKind::Direct), Some(DeviceRole::Member)),
        ];
        // 不在线的设备不算路径；在线但还不知道路径的不算直连也不算中继。
        assert_eq!(core_from_entries(&list), joined(4, 3, 1, 1));
    }

    #[test]
    fn runtime_state_from_the_stop_handle() {
        assert_eq!(runtime_from(true, true, None), Runtime::Running);
        assert_eq!(runtime_from(true, false, None), Runtime::Stopping);
        assert_eq!(runtime_from(true, true, Some("旧错误")), Runtime::Running);
        assert_eq!(runtime_from(false, false, None), Runtime::Idle);
        assert_eq!(runtime_from(false, false, Some("网卡：坏了")), Runtime::Exited { error: "网卡：坏了".into() });
        assert_eq!(Runtime::Running.label(), "running");
        assert_eq!(exited().label(), "exited");
    }

    // FP-R147-03：异常断连提示
    #[test]
    fn alert_only_when_a_connection_drops() {
        assert!(should_alert(Some(State::Connected), State::Reconnecting));
        assert!(!should_alert(Some(State::Connected), State::Connected));
        assert!(!should_alert(Some(State::Connecting), State::Reconnecting));
        assert!(!should_alert(Some(State::Reconnecting), State::Reconnecting));
        assert!(!should_alert(Some(State::Connected), State::Stopped));
        assert!(!should_alert(None, State::Reconnecting));
        let v = view(&ShellFacts { prev_state: Some(State::Connected), ..facts() }, &exited(), &Core::Unreachable);
        assert!(v.alert);
        let text = v.alert_text.unwrap();
        // 第一行用用户的话说清楚发生了什么、Nexus 在做什么；技术原因只放第二行。
        let mut lines = text.lines();
        assert_eq!(
            lines.next(),
            Some("与个人网络的连接中断了，Nexus 正在自动重连（1 秒后）。重连期间流量暂停，不会绕过 VPN。")
        );
        assert_eq!(lines.next(), Some("详情：网卡：Bad file descriptor"));
        assert_eq!(lines.next(), None);
        // 没有错误原因时只有一行。
        let v = view(&ShellFacts { prev_state: Some(State::Connected), ..facts() }, &Runtime::Idle, &Core::Unreachable);
        assert!(!v.alert_text.unwrap().contains('\n'));
        let v = view(&ShellFacts { prev_state: Some(State::Connected), ..facts() }, &Runtime::Running, &joined(1, 1, 1, 0));
        assert!(!v.alert && v.alert_text.is_none());
        // 很长的错误截断，避免把整段日志塞进通知。
        let long = Runtime::Exited { error: "x".repeat(500) };
        let v = view(&ShellFacts { prev_state: Some(State::Connected), ..facts() }, &long, &Core::Unreachable);
        let text = v.alert_text.unwrap();
        let detail = text.lines().nth(1).unwrap();
        assert!(detail.chars().count() <= 64 && detail.ends_with('…'), "{detail}");
        // 多行的错误只取第一行。
        let multi = Runtime::Exited { error: "连接被拒绝\n  at line 2\n  at line 3".into() };
        let v = view(&ShellFacts { prev_state: Some(State::Connected), ..facts() }, &multi, &Core::Unreachable);
        assert_eq!(v.alert_text.unwrap().lines().nth(1), Some("详情：连接被拒绝"));
        // 没网时说清楚在等网络，不说“正在重连”。
        let v = view(&ShellFacts { prev_state: Some(State::Connected), has_network: false, ..facts() }, &Runtime::Running, &Core::Unreachable);
        assert!(v.alert);
        assert_eq!(v.alert_text.unwrap(), "手机现在没有可用网络，Nexus 会在网络恢复后自动重新连接。");
        // 网络刚恢复：马上重试。
        let back = ShellFacts { prev_state: Some(State::Connected), trigger: Trigger::NetworkAvailable, ..facts() };
        assert!(view(&back, &Runtime::Idle, &Core::Unreachable).alert_text.unwrap().contains("正在自动重连（马上重试）"));
    }

    // FP-R147-04：退避重连计划
    #[test]
    fn backoff_doubles_up_to_a_minute() {
        let delays: Vec<u64> = (0..9).map(backoff_delay_ms).collect();
        assert_eq!(delays, [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000]);
        assert_eq!(backoff_delay_ms(u32::MAX), 60_000);
    }

    #[test]
    fn restart_only_a_dead_runtime_of_an_enabled_vpn() {
        let f = facts();
        assert_eq!(reconnect_action(&f, &exited()), Action::Restart { delay_ms: 1_000 });
        assert_eq!(reconnect_action(&f, &Runtime::Idle), Action::Restart { delay_ms: 1_000 });
        assert_eq!(reconnect_action(&ShellFacts { attempt: 3, ..facts() }, &exited()), Action::Restart { delay_ms: 8_000 });
        // 网络刚恢复：马上重试。
        let back = ShellFacts { attempt: 6, trigger: Trigger::NetworkAvailable, ..facts() };
        assert_eq!(reconnect_action(&back, &exited()), Action::Restart { delay_ms: NETWORK_BACK_DELAY_MS });
        // 没网：等。
        assert_eq!(reconnect_action(&ShellFacts { has_network: false, ..facts() }, &exited()), Action::WaitNetwork);
        // 运行时健康时不动（切网由运行时自己迁移路径）。
        let switched = ShellFacts { trigger: Trigger::NetworkChanged, ..facts() };
        assert_eq!(reconnect_action(&switched, &Runtime::Running), Action::None);
        assert_eq!(reconnect_action(&switched, &Runtime::Stopping), Action::None);
        // 用户停用、网卡没建立、受管接管正在生效：不动。
        assert_eq!(reconnect_action(&ShellFacts { user_enabled: false, ..facts() }, &exited()), Action::None);
        assert_eq!(reconnect_action(&ShellFacts { service_active: false, ..facts() }, &exited()), Action::None);
        assert_eq!(reconnect_action(&ShellFacts { managed_activating: true, ..facts() }, &exited()), Action::None);
        // view 里带上同样的动作。
        assert_eq!(view(&f, &exited(), &Core::Unreachable).action, Action::Restart { delay_ms: 1_000 });
        assert_eq!(view(&f, &Runtime::Running, &joined(1, 1, 1, 0)).action, Action::None);
    }

    #[test]
    fn poll_interval_follows_state_and_power_mode() {
        assert_eq!(poll_interval_ms(State::Reconnecting, "powersave"), 5_000);
        assert_eq!(poll_interval_ms(State::Connecting, "balanced"), 5_000);
        assert_eq!(poll_interval_ms(State::Connected, "realtime"), 10_000);
        assert_eq!(poll_interval_ms(State::Connected, "balanced"), 15_000);
        assert_eq!(poll_interval_ms(State::NotJoined, "powersave"), 30_000);
        assert_eq!(poll_interval_ms(State::Connected, "??"), 15_000);
        assert_eq!(view(&facts(), &Runtime::Running, &joined(1, 1, 1, 0)).next_poll_ms, 15_000);
    }

    // FP-R147-05：开机 / Always-on / 粘性重启
    #[test]
    fn auto_start_decisions() {
        use StartTrigger::*;
        for pref in [None, Some(true), Some(false)] {
            assert!(should_auto_start(User, pref));
            assert!(should_auto_start(AlwaysOn, pref));
        }
        assert!(should_auto_start(Sticky, None));
        assert!(should_auto_start(Sticky, Some(true)));
        assert!(!should_auto_start(Sticky, Some(false)));
        assert!(should_auto_start(Boot, Some(true)));
        assert!(!should_auto_start(Boot, None));
        assert!(!should_auto_start(Boot, Some(false)));
        // 应用升级后（MY_PACKAGE_REPLACED）与开机同样的规则。
        assert!(should_auto_start(Upgrade, Some(true)));
        assert!(!should_auto_start(Upgrade, None));
        assert!(!should_auto_start(Upgrade, Some(false)));
        assert_eq!(StartTrigger::parse("upgrade"), Some(Upgrade));
        assert_eq!(StartTrigger::parse("boot"), Some(Boot));
        assert_eq!(StartTrigger::parse("always_on"), Some(AlwaysOn));
        assert_eq!(StartTrigger::parse("sticky"), Some(Sticky));
        assert_eq!(StartTrigger::parse("user"), Some(User));
        assert_eq!(StartTrigger::parse("other"), None);
    }

    #[test]
    fn view_serializes_for_the_shell() {
        let v = serde_json::to_value(view(&ShellFacts { attempt: 2, ..facts() }, &exited(), &Core::Unreachable)).unwrap();
        assert_eq!(v["state"], "reconnecting");
        assert_eq!(v["level"], "warn");
        assert_eq!(v["action"]["kind"], "restart");
        assert_eq!(v["action"]["delay_ms"], 4_000);
        assert_eq!(v["runtime"], "exited");
        let facts: ShellFacts =
            serde_json::from_str(r#"{"user_enabled":true,"prev_state":"connected","trigger":"network_available"}"#).unwrap();
        assert_eq!(facts.prev_state, Some(State::Connected));
        assert_eq!(facts.trigger, Trigger::NetworkAvailable);
        assert!(!facts.service_active);
    }

    // covers: R174
    #[test]
    fn transition_fields_explain_why_connected_became_reconnecting() {
        let mut f = facts();
        f.prev_state = Some(State::Connected);
        f.attempt = 2;
        let runtime = exited();
        let core = Core::Unreachable;
        let v = view(&f, &runtime, &core);
        let fields = transition_fields(&f, &runtime, &core, &v);
        assert_eq!(fields["from"], "connected");
        assert_eq!(fields["to"], "reconnecting");
        assert_eq!(fields["runtime"], "exited");
        assert_eq!(fields["exit_error"], "网卡：Bad file descriptor");
        assert_eq!(fields["core"], "控制套接字连不上");
        assert_eq!(fields["action"]["kind"], "restart");
        assert_eq!(fields["attempt"], 2);
    }
}
