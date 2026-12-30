//! Android VPN 的真实连接状态与自动恢复（R147，`docs/feature-points/android-vpn-state.md`）。
//!
//! 这里只有纯函数：外壳（`NexusVpnService`）交来它知道的事实，核心给出运行时与控制套接字上看到的事实，
//! 合成前台通知要显示的状态、断连提醒、下一次刷新的间隔，以及要不要按退避重启核心运行时。
//! Java 一侧只负责收集事实、显示结果、执行动作。

use nexus_cli::proxy_engine::CurrentRoute;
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
    /// 连接中/重连中已经连续刷新了几轮（R281）：外壳据此做有上限的退避，避免永远每 5 秒唤醒。
    pub busy_round: u32,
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
    /// 已入网：其他设备数、在线的其他设备数、在线设备里直连与经中继的各几台；
    /// `peers` 是其他设备逐台的名字与状况（R176：通知里写出设备名）。
    Joined { others: u32, online: u32, direct: u32, relay: u32, peers: Vec<Peer> },
    /// 本机已入网，但这次没等到其他设备的探测结果（有设备离线或很慢时，逐台探测要等满超时）。
    /// 入网与否只看本机，不因为别的设备慢而当成“核心连不上”（实测 2026-12-10：离线设备让通知一直停在“正在连接”）。
    JoinedPending,
    /// 本机以为自己在网络里，但其他设备回应「发出请求的设备不在名册里」，且没有一台在线（R181：
    /// 被移出、或同名设备在别处重新加入后本机的旧身份失效）。`rejected_by` 是这样回应的设备数。
    Evicted { rejected_by: u32 },
    /// 核心报错。
    Failed(String),
}

/// 网络里的另一台设备（R176）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub online: bool,
    /// 在线时的路径；还不知道时为 `None`。
    pub path: Option<nexus_core_proto::PathKind>,
    /// 在线时探测到的往返时间（R196）。
    pub rtt_ms: Option<u64>,
}

/// 由本机 `Status` 与（可能超时的）`List` 结果得出核心事实：入网与否只看本机；
/// 列表超时（`list` 为 `None`）时是 [`Core::JoinedPending`]，不是“核心连不上”。
/// 其他设备拒绝本机、说本机不在名册里时探测记下的原因片段（`deny_text` 的 `PeerNotInRoster`）。
pub const NOT_IN_ROSTER: &str = "不在名册";

/// 由最近的诊断事件数出：最后一次探测结果是「对端说本机不在名册里」的设备有几台（R181）。
pub fn rejected_by_roster(events: &[nexus_fabric::diag::Event]) -> u32 {
    let mut last: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
    for e in events {
        let Some(peer) = e.fields.get("peer").and_then(|v| v.as_str()) else { continue };
        match e.kind.as_str() {
            "peer.online" => {
                last.insert(peer, false);
            }
            "peer.offline" => {
                let reason = e.fields.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                last.insert(peer, reason.contains(NOT_IN_ROSTER));
            }
            _ => {}
        }
    }
    last.values().filter(|rejected| **rejected).count() as u32
}

/// 已入网但没有一台其他设备在线、且有设备说本机不在名册里：本机身份已失效（R181）。
pub fn with_eviction(core: Core, rejected_by: u32) -> Core {
    match core {
        Core::Joined { online: 0, .. } | Core::JoinedPending if rejected_by > 0 => Core::Evicted { rejected_by },
        core => core,
    }
}

pub fn core_from_status(local: &nexus_wire::StatusReport, list: Option<&[nexus_wire::ListEntry]>) -> Core {
    if local.role.is_none() {
        return Core::NotJoined;
    }
    match list {
        Some(entries) => match core_from_entries(entries) {
            // 两次请求之间刚好退网：以列表为准。
            Core::NotJoined => Core::NotJoined,
            core => core,
        },
        None => Core::JoinedPending,
    }
}

/// 由 `List` 的结果得出核心事实（只读，不会生成加入码）。
pub fn core_from_entries(entries: &[nexus_wire::ListEntry]) -> Core {
    if !entries.iter().any(|e| e.is_self && e.report.role.is_some()) {
        return Core::NotJoined;
    }
    let (mut others, mut online, mut direct, mut relay) = (0, 0, 0, 0);
    let mut peers = Vec::new();
    for e in entries.iter().filter(|e| !e.is_self) {
        others += 1;
        peers.push(Peer {
            name: e.report.name.clone(),
            online: e.report.online,
            path: if e.report.online { e.report.path } else { None },
            rtt_ms: if e.report.online { e.report.rtt_ms } else { None },
        });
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
    Core::Joined { others, online, direct, relay, peers }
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
        (_, Core::NotJoined | Core::Evicted { .. }) => State::NotJoined,
        (_, Core::Joined { .. } | Core::JoinedPending) => State::Connected,
    }
}

/// 从已连接变为断开重连时提醒一次。
pub fn should_alert(prev: Option<State>, next: State) -> bool {
    prev == Some(State::Connected) && next == State::Reconnecting
}

/// 下一次刷新的间隔（R281）：档位统一由 [`nexus_net_core::power::PowerPolicy`] 决定。
/// 状态刷新只读本地缓存（不探测名册），因此稳定状态按分钟级：
/// 平衡 60 秒、省电 180 秒、实时 10 秒；连接中/重连中从 5 秒起按轮次翻倍并封顶
/// （平衡/实时 60/30 秒、省电 120 秒），不会永远每 5 秒唤醒一次。
pub fn poll_interval_ms(state: State, power_mode: &str, busy_round: u32) -> u64 {
    let mode = power_mode.trim();
    let busy = matches!(state, State::Connecting | State::Reconnecting);
    if let Some(interval) = crate::mobile_power::four_tier_poll_interval_ms(mode, busy, busy_round)
    {
        return interval;
    }
    let policy = nexus_net_core::power::PowerPolicy::for_mode(nexus_net_core::power::PowerMode::parse(mode));
    if busy {
        nexus_net_core::power::busy_poll_interval_ms(
            policy.busy_poll_base_ms,
            policy.busy_poll_max_ms,
            busy_round,
        )
    } else {
        policy.status_poll_interval_ms
    }
}

/// 通知的内容与外壳要做的事。
///
/// R176 起通知的标题就是状态（系统已在通知头部显示应用名，不再写“Nexus”）：
/// `title` 一眼看懂连没连上、几台在线；`text` 是折叠时的第二行（在线设备名与路径，或下一步怎么办）；
/// `big_text` 是展开后的逐台列表；`sub_text` 放在通知头部应用名之后（本地代理引擎）；
/// `public_title` / `public_text` 是锁屏上显示的版本，不含设备名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusView {
    pub ok: bool,
    pub state: State,
    pub level: Level,
    pub title: String,
    pub text: String,
    pub big_text: Option<String>,
    pub sub_text: Option<String>,
    pub public_title: String,
    pub public_text: String,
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
    /// 本机身份已不被网络认可（R181）：外壳据此显示「离开并重新加入」。
    pub evicted: bool,
    /// 首页测量面板的延迟（R196）。
    pub latency: Latency,
}

/// 首页「当前网络」的延迟（R196）：到在线、往返最小的其他设备的节点往返。没测到时不给数字。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Latency {
    /// `path` 是给人看的「直连」「中继」，不知道时为空。
    Measured { ms: u64, device: String, path: Option<&'static str> },
    /// 已入网，但设备列表这次没等到，或在线设备还没有往返时间：「检查中…」。
    Pending,
    /// 已入网，没有在线的其他设备。
    NoPeer,
    /// VPN 在跑，但本机还没有加入网络：「未入网」。
    NotJoined,
    /// VPN 没在跑、在连接/重连。
    Disconnected,
}

/// 由状态与核心事实得出延迟（R196）。选设备的规则与 [`nexus_wire::lowest_rtt_peer`] 相同：
/// 在线、有往返时间的设备里往返最小的，相同时按名字。
pub fn latency(state: State, core: &Core) -> Latency {
    if state == State::NotJoined || (state == State::Connected && matches!(core, Core::NotJoined)) {
        return Latency::NotJoined;
    }
    if state != State::Connected {
        return Latency::Disconnected;
    }
    let peers = match core {
        Core::Joined { peers, .. } => peers,
        Core::JoinedPending => return Latency::Pending,
        _ => return Latency::Disconnected,
    };
    if !peers.iter().any(|p| p.online) {
        return Latency::NoPeer;
    }
    let best = peers
        .iter()
        .filter(|p| p.online)
        .filter_map(|p| p.rtt_ms.map(|ms| (ms, p)))
        .min_by(|(a, pa), (b, pb)| a.cmp(b).then_with(|| pa.name.cmp(&pb.name)));
    match best {
        Some((ms, p)) => Latency::Measured {
            ms,
            device: p.name.clone(),
            path: p.path.map(|k| match k {
                nexus_core_proto::PathKind::Direct => "直连",
                nexus_core_proto::PathKind::Relay => "中继",
            }),
        },
        None => Latency::Pending,
    }
}

/// 折叠时最多点名几台在线设备，展开后最多列几台。
const COLLAPSED_NAMES: usize = 3;
const EXPANDED_LINES: usize = 8;
/// 设备名在通知里最多显示的字数。
const NAME_CHARS: usize = 16;

fn path_label(peer: &Peer) -> &'static str {
    match (peer.online, peer.path) {
        (false, _) => "暂未在线",
        (true, Some(nexus_core_proto::PathKind::Direct)) => "直连",
        (true, Some(nexus_core_proto::PathKind::Relay)) => "中继",
        (true, None) => "连接中",
    }
}

/// 在线的排前面，其中直连、中继、还不知道路径依次；同类按名字。
fn sorted_peers(peers: &[Peer]) -> Vec<&Peer> {
    let rank = |p: &Peer| match (p.online, p.path) {
        (true, Some(nexus_core_proto::PathKind::Direct)) => 0,
        (true, Some(nexus_core_proto::PathKind::Relay)) => 1,
        (true, None) => 2,
        (false, _) => 3,
    };
    let mut out: Vec<&Peer> = peers.iter().collect();
    out.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
    out
}

/// 已连接且有设备在线时折叠的第二行：`MacBook 直连 · NAS 中继 · 等 2 台`；
/// 没有逐台信息时退回路径计数 `直连 1 · 中继 1`。
fn online_line(peers: &[Peer], online: u32, direct: u32, relay: u32) -> String {
    let named: Vec<&Peer> = sorted_peers(peers).into_iter().filter(|p| p.online).collect();
    if named.is_empty() {
        let paths: Vec<String> = [("直连", direct), ("中继", relay)]
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(label, n)| format!("{label} {n}"))
            .collect();
        return if paths.is_empty() { format!("{online} 台在线") } else { paths.join(" · ") };
    }
    let mut parts: Vec<String> = named
        .iter()
        .take(COLLAPSED_NAMES)
        .map(|p| format!("{} {}", short(&p.name, NAME_CHARS), path_label(p)))
        .collect();
    if named.len() > COLLAPSED_NAMES {
        parts.push(format!("等 {} 台", named.len() - COLLAPSED_NAMES));
    }
    parts.join(" · ")
}

/// 展开后的逐台列表：每行 `名字 · 直连/中继/连接中/暂未在线`，最多 8 行，多出的合成一行。
fn peer_lines(peers: &[Peer]) -> Option<String> {
    if peers.is_empty() {
        return None;
    }
    let sorted = sorted_peers(peers);
    let mut lines: Vec<String> = sorted
        .iter()
        .take(EXPANDED_LINES)
        .map(|p| format!("{} · {}", short(&p.name, NAME_CHARS), path_label(p)))
        .collect();
    if sorted.len() > EXPANDED_LINES {
        lines.push(format!("…另有 {} 台", sorted.len() - EXPANDED_LINES));
    }
    Some(lines.join("\n"))
}

/// 由外壳与核心的事实得出通知内容和动作。
pub fn view(facts: &ShellFacts, runtime: &Runtime, core: &Core) -> StatusView {
    view_with_proxy(facts, runtime, core, None)
}

/// 节点名在通知头部最多显示的字数（R187）。
const NODE_CHARS: usize = 16;

/// 节点在通知里的叫法：`DIRECT` / `REJECT` 说人话。
fn node_label(name: &str) -> String {
    match name {
        "DIRECT" => "直连".to_string(),
        "REJECT" | "REJECT-DROP" => "拒绝".to_string(),
        other => short(other, NODE_CHARS),
    }
}

/// 展开后的代理节点行：`代理节点：节点选择 → 自动选择 → 香港 01 · 86 ms`；链太长时只留首尾。
fn proxy_line(route: &CurrentRoute) -> String {
    let names: Vec<String> = route.chain.iter().map(|n| node_label(n)).collect();
    let path = if names.len() > 4 {
        format!("{} → … → {}", names[0], names[names.len() - 1])
    } else {
        names.join(" → ")
    };
    match route.delay_ms {
        Some(ms) => format!("代理节点：{path} · {ms} ms"),
        None => format!("代理节点：{path}"),
    }
}

/// 同 [`view`]，另带本地代理引擎当前实际走的节点（R187）：头部显示 `代理 · 节点`，展开后显示整条选择链；
/// 锁屏版本不显示节点名。不知道节点时（引擎启动中、查询失败）头部仍是 `本地代理引擎`。
pub fn view_with_proxy(facts: &ShellFacts, runtime: &Runtime, core: &Core, proxy: Option<&CurrentRoute>) -> StatusView {
    let state = classify(facts, runtime, core);
    let action = reconnect_action(facts, runtime);
    let empty = Vec::new();
    let (others, online, direct, relay, peers) = match core {
        Core::Joined { others, online, direct, relay, peers } => (*others, *online, *direct, *relay, peers),
        _ => (0, 0, 0, 0, &empty),
    };
    let mut big_text = None;
    let (level, title, text) = match state {
        State::Stopped => (Level::Info, "VPN 已停止".to_string(), "打开 Nexus 重新连接".to_string()),
        State::Connecting => (Level::Info, "正在连接…".to_string(), "连上你的个人网络后显示在线设备".to_string()),
        State::NotJoined if matches!(core, Core::Evicted { .. }) => (
            Level::Warn,
            "这台手机已不在网络里".to_string(),
            "其他设备说它不在名册里。打开 Nexus 点「离开并重新加入」".to_string(),
        ),
        State::NotJoined => (Level::Warn, "未入网".to_string(), "打开 Nexus 用加入码加入网络".to_string()),
        State::Reconnecting if !facts.has_network => {
            (Level::Warn, "等待网络".to_string(), "手机没有可用网络，恢复后自动重连".to_string())
        }
        State::Reconnecting => {
            let when = match action {
                Action::Restart { delay_ms } if delay_ms >= 1_000 => format!("{} 秒后", delay_ms / 1_000),
                _ => "马上重试".to_string(),
            };
            (
                Level::Warn,
                "连接已断开 · 正在重连".to_string(),
                format!("第 {} 次，{when} · 期间流量暂停，不会绕过 VPN", facts.attempt.saturating_add(1)),
            )
        }
        State::Connected if matches!(core, Core::JoinedPending) => {
            (Level::Ok, "已连接".to_string(), "正在检查其他设备…".to_string())
        }
        State::Connected if others == 0 => (Level::Ok, "已连接".to_string(), "网络里暂无其他设备".to_string()),
        State::Connected if online == 0 => {
            big_text = peer_lines(peers);
            (Level::Info, "已入网 · 暂未看到其他设备在线".to_string(), format!("暂未看到 {others} 台设备在线"))
        }
        State::Connected => {
            big_text = peer_lines(peers);
            (Level::Ok, format!("已连接 · 约 {online}/{others} 台在线"), online_line(peers, online, direct, relay))
        }
    };
    let proxy = proxy.filter(|_| facts.proxy_engine && state != State::Stopped);
    let sub_text = match proxy {
        Some(route) => Some(format!("代理 · {}", node_label(&route.node))),
        None => (facts.proxy_engine && state != State::Stopped).then(|| "本地代理引擎".to_string()),
    };
    if let Some(route) = proxy {
        let line = proxy_line(route);
        big_text = Some(match big_text {
            Some(list) => format!("{list}\n\n{line}"),
            None => line,
        });
    }
    // 锁屏上只说状态：设备名只在解锁后看到。
    let public_text = match state {
        State::Connected => String::new(),
        _ => text.clone(),
    };
    let public_title = title.clone();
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
        title,
        text,
        big_text,
        sub_text,
        public_title,
        public_text,
        alert,
        alert_text,
        action,
        next_poll_ms: poll_interval_ms(state, &facts.power_mode, facts.busy_round),
        runtime: runtime.label(),
        others,
        online,
        direct,
        relay,
        evicted: matches!(core, Core::Evicted { .. }),
        latency: latency(state, core),
    }
}

/// 状态变化时记进诊断日志（R174）的字段：从哪个状态到哪个状态、为什么（运行时、核心、网络、触发、要做的恢复动作）。
pub fn transition_fields(facts: &ShellFacts, runtime: &Runtime, core: &Core, view: &StatusView) -> serde_json::Value {
    let core_text = match core {
        Core::Unreachable => "控制套接字连不上".to_string(),
        Core::NotJoined => "未入网".to_string(),
        Core::JoinedPending => "已入网，设备列表还没探测完".to_string(),
        Core::Evicted { rejected_by } => format!("{rejected_by} 台设备说本机不在名册里"),
        Core::Joined { others, online, direct, relay, .. } => format!("其他 {others} 台，在线 {online}（直连 {direct}，中继 {relay}）"),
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
        Core::Joined { others, online, direct, relay, peers: Vec::new() }
    }

    fn peer(name: &str, online: bool, path: Option<PathKind>) -> Peer {
        Peer { name: name.into(), online, path, rtt_ms: None }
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
                last_seen: None,
                degraded: false,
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
            assert!(!v.title.contains("已连接") && !v.text.contains("已连接"), "{v:?}");
            assert!(v.ok);
        }
        let v = view(&ShellFacts { service_active: false, ..facts() }, &Runtime::Idle, &Core::Unreachable);
        assert_eq!((v.state, v.level, v.title.as_str()), (State::Stopped, Level::Info, "VPN 已停止"));
        assert_eq!(v.text, "打开 Nexus 重新连接");
        let v = view(&facts(), &Runtime::Running, &Core::Unreachable);
        assert_eq!((v.state, v.level, v.title.as_str()), (State::Connecting, Level::Info, "正在连接…"));
        assert_eq!(v.text, "连上你的个人网络后显示在线设备");
        let v = view(&facts(), &Runtime::Running, &Core::NotJoined);
        assert_eq!((v.state, v.level), (State::NotJoined, Level::Warn));
        assert_eq!((v.title.as_str(), v.text.as_str()), ("未入网", "打开 Nexus 用加入码加入网络"));
        let v = view(&ShellFacts { has_network: false, ..facts() }, &Runtime::Running, &Core::Unreachable);
        assert_eq!((v.state, v.level), (State::Reconnecting, Level::Warn));
        assert_eq!((v.title.as_str(), v.text.as_str()), ("等待网络", "手机没有可用网络，恢复后自动重连"));
        let v = view(&ShellFacts { attempt: 1, ..facts() }, &exited(), &Core::Unreachable);
        assert_eq!(v.title, "连接已断开 · 正在重连");
        assert_eq!(v.text, "第 2 次，2 秒后 · 期间流量暂停，不会绕过 VPN");
        let v = view(&ShellFacts { trigger: Trigger::NetworkAvailable, ..facts() }, &exited(), &Core::Unreachable);
        assert_eq!(v.text, "第 1 次，马上重试 · 期间流量暂停，不会绕过 VPN");
    }

    #[test]
    fn connected_text_counts_devices_and_paths() {
        let v = view(&facts(), &Runtime::Running, &joined(3, 2, 1, 1));
        assert_eq!((v.state, v.level), (State::Connected, Level::Ok));
        assert_eq!((v.title.as_str(), v.text.as_str()), ("已连接 · 约 2/3 台在线", "直连 1 · 中继 1"));
        assert_eq!((v.others, v.online, v.direct, v.relay), (3, 2, 1, 1));
        let v = view(&facts(), &Runtime::Running, &joined(1, 1, 1, 0));
        assert_eq!((v.title.as_str(), v.text.as_str()), ("已连接 · 约 1/1 台在线", "直连 1"));
        let v = view(&facts(), &Runtime::Running, &joined(2, 1, 0, 1));
        assert_eq!((v.title.as_str(), v.text.as_str()), ("已连接 · 约 1/2 台在线", "中继 1"));
        let v = view(&facts(), &Runtime::Running, &joined(0, 0, 0, 0));
        assert_eq!((v.level, v.title.as_str(), v.text.as_str()), (Level::Ok, "已连接", "网络里暂无其他设备"));
        let v = view(&facts(), &Runtime::Running, &joined(3, 0, 0, 0));
        assert_eq!((v.level, v.title.as_str()), (Level::Info, "已入网 · 暂未看到其他设备在线"));
        assert_eq!(v.text, "暂未看到 3 台设备在线");
        // R142/R143 的本地代理引擎提示保留，R176 起放在通知头部。
        let v = view(&ShellFacts { proxy_engine: true, ..facts() }, &Runtime::Running, &joined(1, 1, 0, 1));
        assert_eq!(v.sub_text.as_deref(), Some("本地代理引擎"));
        let v = view(&ShellFacts { proxy_engine: true, ..facts() }, &Runtime::Running, &Core::NotJoined);
        assert_eq!(v.sub_text.as_deref(), Some("本地代理引擎"));
        let v = view(&ShellFacts { proxy_engine: true, service_active: false, ..facts() }, &Runtime::Idle, &Core::Unreachable);
        assert_eq!(v.sub_text, None);
        assert_eq!(view(&facts(), &Runtime::Running, &joined(1, 1, 0, 1)).sub_text, None);
    }

    // covers: R176
    // FP-R176-01：标题是状态，第二行点名在线设备与路径
    #[test]
    fn connected_notification_names_online_devices() {
        let peers = vec![
            peer("nas", true, Some(PathKind::Relay)),
            peer("macbook", true, Some(PathKind::Direct)),
            peer("old-phone", false, None),
        ];
        let core = Core::Joined { others: 3, online: 2, direct: 1, relay: 1, peers };
        let v = view(&facts(), &Runtime::Running, &core);
        assert_eq!(v.title, "已连接 · 约 2/3 台在线");
        assert_eq!(v.text, "macbook 直连 · nas 中继");
        assert_eq!(v.big_text.as_deref(), Some("macbook · 直连\nnas · 中继\nold-phone · 暂未在线"));
        // 在线但路径未知的写“连接中”；超过 3 台在线时折叠行只点名前 3 台。
        let peers: Vec<Peer> = ["a", "b", "c", "d", "e"].iter().map(|n| peer(n, true, None)).collect();
        let core = Core::Joined { others: 5, online: 5, direct: 0, relay: 0, peers };
        let v = view(&facts(), &Runtime::Running, &core);
        assert_eq!(v.text, "a 连接中 · b 连接中 · c 连接中 · 等 2 台");
        // 很长的设备名截断；展开后最多 8 行。
        let peers: Vec<Peer> = (0..11).map(|i| peer(&format!("device-with-a-very-long-name-{i:02}"), true, Some(PathKind::Direct))).collect();
        let core = Core::Joined { others: 11, online: 11, direct: 11, relay: 0, peers };
        let v = view(&facts(), &Runtime::Running, &core);
        let big = v.big_text.unwrap();
        assert_eq!(big.lines().count(), 9);
        assert_eq!(big.lines().last(), Some("…另有 3 台"));
        assert!(big.lines().next().unwrap().starts_with("device-with-a-ve…"), "{big}");
        // 暂未看到在线时展开也列出来。
        let core = Core::Joined { others: 1, online: 0, direct: 0, relay: 0, peers: vec![peer("nas", false, None)] };
        assert_eq!(view(&facts(), &Runtime::Running, &core).big_text.as_deref(), Some("nas · 暂未在线"));
    }

    fn route(chain: &[&str], delay_ms: Option<u32>) -> CurrentRoute {
        CurrentRoute {
            group: chain[0].into(),
            chain: chain.iter().map(|s| s.to_string()).collect(),
            node: chain[chain.len() - 1].into(),
            delay_ms,
        }
    }

    // FP-R187-02：通知头部显示代理引擎当前节点，展开看选择链，锁屏不显示
    #[test]
    fn notification_names_the_proxy_node() {
        // covers: R187
        let f = ShellFacts { proxy_engine: true, ..facts() };
        let core = Core::Joined { others: 1, online: 1, direct: 1, relay: 0, peers: vec![peer("macbook", true, Some(PathKind::Direct))] };
        let r = route(&["节点选择", "自动选择", "香港 01"], Some(86));
        let v = view_with_proxy(&f, &Runtime::Running, &core, Some(&r));
        assert_eq!(v.sub_text.as_deref(), Some("代理 · 香港 01"));
        assert_eq!(v.title, "已连接 · 约 1/1 台在线", "标题仍是连接状态");
        assert_eq!(v.big_text.as_deref(), Some("macbook · 直连\n\n代理节点：节点选择 → 自动选择 → 香港 01 · 86 ms"));
        // 锁屏版本不含节点名（外壳也不给锁屏版本设 sub_text）。
        assert!(!v.public_title.contains("香港") && !v.public_text.contains("香港"), "{v:?}");

        // 直连、没测过延迟：说人话，不编造延迟；没有其他设备时展开只有这一行。
        let v = view_with_proxy(&f, &Runtime::Running, &joined(0, 0, 0, 0), Some(&route(&["节点选择", "DIRECT"], None)));
        assert_eq!(v.sub_text.as_deref(), Some("代理 · 直连"));
        assert_eq!(v.big_text.as_deref(), Some("代理节点：节点选择 → 直连"));
        // 很长的节点名截断；链太长只留首尾。
        let long = route(&["a", "b", "c", "d", "🇭🇰 香港 IPLC 专线 01 | 倍率 1.5x | 解锁流媒体"], Some(40));
        let v = view_with_proxy(&f, &Runtime::Running, &joined(0, 0, 0, 0), Some(&long));
        assert_eq!(v.sub_text.as_deref(), Some("代理 · 🇭🇰 香港 IPLC 专线 01…"));
        assert_eq!(v.big_text.as_deref(), Some("代理节点：a → … → 🇭🇰 香港 IPLC 专线 01… · 40 ms"));

        // 不知道节点：仍是「本地代理引擎」；没启用引擎或 VPN 已停止：不显示节点。
        assert_eq!(view_with_proxy(&f, &Runtime::Running, &core, None).sub_text.as_deref(), Some("本地代理引擎"));
        assert_eq!(view_with_proxy(&facts(), &Runtime::Running, &core, Some(&r)).sub_text, None);
        let stopped = ShellFacts { service_active: false, user_enabled: false, ..f.clone() };
        let v = view_with_proxy(&stopped, &Runtime::Idle, &Core::Unreachable, Some(&r));
        assert_eq!((v.sub_text, v.big_text), (None, None));
    }

    // FP-R176-02：锁屏版本不含设备名
    #[test]
    fn lock_screen_version_hides_device_names() {
        let core = Core::Joined { others: 1, online: 1, direct: 1, relay: 0, peers: vec![peer("macbook", true, Some(PathKind::Direct))] };
        let v = view(&facts(), &Runtime::Running, &core);
        assert_eq!((v.public_title.as_str(), v.public_text.as_str()), ("已连接 · 约 1/1 台在线", ""));
        assert!(!v.public_title.contains("macbook"));
        let v = view(&facts(), &Runtime::Running, &Core::NotJoined);
        assert_eq!((v.public_title.as_str(), v.public_text.as_str()), ("未入网", "打开 Nexus 用加入码加入网络"));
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
        // 逐台信息给通知点名用（R176）；不在线的不带路径。
        let peers = vec![
            peer("home", true, Some(PathKind::Direct)),
            peer("laptop", true, Some(PathKind::Relay)),
            peer("nas", true, None),
            peer("vps", false, None),
        ];
        assert_eq!(core_from_entries(&list), Core::Joined { others: 4, online: 3, direct: 1, relay: 1, peers });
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

    // covers: R104, R281
    #[test]
    fn poll_interval_follows_state_and_power_mode() {
        // 稳定状态只读缓存，轮询放宽到分钟级；模式切换立即反映在下一次间隔。
        assert_eq!(poll_interval_ms(State::Connected, "balanced", 0), 60_000);
        assert_eq!(poll_interval_ms(State::Connected, "powersave", 0), 180_000);
        assert_eq!(poll_interval_ms(State::NotJoined, "powersave", 0), 180_000);
        assert_eq!(poll_interval_ms(State::Connected, "realtime", 0), 10_000);
        assert_eq!(poll_interval_ms(State::Connected, "??", 0), 60_000);
        // 连接中/重连中从 5 秒起按轮次翻倍并有上限，不会无限停在 5 秒。
        assert_eq!(poll_interval_ms(State::Connecting, "balanced", 0), 5_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "powersave", 0), 5_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "balanced", 1), 10_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "balanced", 3), 40_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "balanced", 9), 60_000);
        assert_eq!(poll_interval_ms(State::Connecting, "powersave", 9), 120_000);
        assert_eq!(poll_interval_ms(State::Connecting, "realtime", 9), 30_000);
        // 模式切换：同一状态不同档位得到不同间隔。
        assert!(poll_interval_ms(State::Connected, "powersave", 0) > poll_interval_ms(State::Connected, "balanced", 0));
        assert!(poll_interval_ms(State::Connected, "balanced", 0) > poll_interval_ms(State::Connected, "realtime", 0));
        // view 带上 facts 的轮次与电源模式。
        assert_eq!(view(&facts(), &Runtime::Running, &joined(1, 1, 1, 0)).next_poll_ms, 60_000);
        let busy = ShellFacts { busy_round: 2, ..facts() };
        assert_eq!(view(&busy, &Runtime::Running, &joined(1, 1, 1, 0)).next_poll_ms, 60_000);
        let reconnect = ShellFacts { prev_state: Some(State::Connected), busy_round: 2, ..facts() };
        assert_eq!(view(&reconnect, &exited(), &Core::Unreachable).next_poll_ms, 20_000);
    }

    // covers: R409 F409-1, F409-2
    #[test]
    fn four_tier_poll_interval_stays_within_idle_wakeup_budget() {
        assert_eq!(poll_interval_ms(State::Connected, "ultra_save_leaf", 0), 180_000);
        assert_eq!(poll_interval_ms(State::Connected, "balanced_smart", 0), 60_000);
        assert_eq!(poll_interval_ms(State::Connected, "always_on_mesh", 0), 15_000);
        assert_eq!(poll_interval_ms(State::Connected, "on_demand_extreme", 0), 300_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "ultra_save_leaf", 9), 120_000);
        assert_eq!(poll_interval_ms(State::Reconnecting, "on_demand_extreme", 9), 180_000);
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
        // R176：外壳按这些字段组装通知。
        assert_eq!(v["title"], "连接已断开 · 正在重连");
        assert!(v["big_text"].is_null() && v["sub_text"].is_null());
        assert_eq!(v["public_title"], "连接已断开 · 正在重连");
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

    // covers: R181
    #[test]
    fn phone_rejected_as_not_in_roster_is_shown_as_evicted() {
        use nexus_fabric::diag::{json, Event, Map};
        let ev = |kind: &str, fields: serde_json::Value| Event {
            t: 0,
            src: "core".into(),
            kind: kind.into(),
            fields: match fields {
                serde_json::Value::Object(m) => m,
                _ => Map::new(),
            },
        };
        let deny = "对端回应错误（Denied）：访问被拒绝：发出请求的设备不在名册里（可能已被移出）";
        let events = vec![
            ev("peer.offline", json!({ "peer": "aaaa", "reason": deny })),
            ev("peer.offline", json!({ "peer": "bbbb", "reason": "5 秒内没有回应" })),
            ev("peer.offline", json!({ "peer": "cccc", "reason": deny })),
            ev("peer.online", json!({ "peer": "cccc" })),
            ev("conn.open", json!({ "peer": "dddd" })),
        ];
        assert_eq!(rejected_by_roster(&events), 1, "only the latest result per peer counts");
        assert_eq!(rejected_by_roster(&[]), 0);

        let none_online = Core::Joined { others: 3, online: 0, direct: 0, relay: 0, peers: vec![] };
        let evicted = with_eviction(none_online.clone(), 1);
        assert_eq!(evicted, Core::Evicted { rejected_by: 1 });
        assert_eq!(with_eviction(none_online.clone(), 0), none_online, "plain offline peers are not eviction");
        assert_eq!(with_eviction(Core::JoinedPending, 2), Core::Evicted { rejected_by: 2 });
        let one_online = Core::Joined { others: 3, online: 1, direct: 1, relay: 0, peers: vec![] };
        assert_eq!(with_eviction(one_online.clone(), 2), one_online, "someone still accepts us");
        assert_eq!(with_eviction(Core::NotJoined, 2), Core::NotJoined);

        let v = view(&facts(), &Runtime::Running, &evicted);
        assert_eq!(v.state, State::NotJoined);
        assert!(v.evicted);
        assert_eq!(v.title, "这台手机已不在网络里");
        assert!(v.text.contains("离开并重新加入"), "{}", v.text);
        assert!(!view(&facts(), &Runtime::Running, &none_online).evicted);
    }

    // 实测 2026-12-10：网络里有离线设备时，设备列表要等满逐台探测的超时；本机已入网就该显示已连接。
    #[test]
    fn joined_phone_is_connected_even_when_the_device_list_times_out() {
        let me = entry("phone", true, true, None, Some(DeviceRole::Member));
        let joined = core_from_status(&me.report, None);
        assert_eq!(joined, Core::JoinedPending);
        assert_eq!(classify(&facts(), &Runtime::Running, &joined), State::Connected);
        let v = view(&facts(), &Runtime::Running, &joined);
        assert_eq!(v.state, State::Connected);
        assert_eq!(v.text, "正在检查其他设备…");
        let lonely = entry("phone", true, true, None, None);
        assert_eq!(core_from_status(&lonely.report, None), Core::NotJoined);
        let list = [me.clone(), entry("laptop", false, true, Some(PathKind::Relay), Some(DeviceRole::Member))];
        assert!(matches!(core_from_status(&me.report, Some(&list)), Core::Joined { online: 1, relay: 1, .. }));
        let left = [entry("phone", true, true, None, None)];
        assert_eq!(core_from_status(&me.report, Some(&left)), Core::NotJoined);
    }

    fn timed(name: &str, online: bool, path: Option<PathKind>, rtt: Option<u64>) -> ListEntry {
        let mut e = entry(name, false, online, path, Some(DeviceRole::Member));
        e.report.rtt_ms = rtt;
        e
    }

    // covers: R196
    // FP-R196-01：选在线、往返最小的设备，与 `lowest_rtt_peer` 同一规则。
    #[test]
    fn latency_is_the_lowest_rtt_online_peer() {
        let entries = vec![
            entry("phone", true, true, None, Some(DeviceRole::Member)),
            timed("a", true, Some(PathKind::Relay), Some(80)),
            timed("b", true, Some(PathKind::Direct), Some(30)),
            timed("c", false, None, Some(5)),
            timed("d", true, Some(PathKind::Relay), Some(30)),
        ];
        let core = core_from_entries(&entries);
        let v = view(&facts(), &Runtime::Running, &core);
        assert_eq!(v.latency, Latency::Measured { ms: 30, device: "b".into(), path: Some("直连") });
        assert_eq!(nexus_wire::lowest_rtt_peer(&entries).map(|e| e.report.name.as_str()), Some("b"));
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["latency"]["state"], "measured");
        assert_eq!(json["latency"]["ms"], 30);
        assert_eq!(json["latency"]["device"], "b");
        assert_eq!(json["latency"]["path"], "直连");
        // 中继。
        let relay = core_from_entries(&[entry("phone", true, true, None, Some(DeviceRole::Member)), timed("a", true, Some(PathKind::Relay), Some(80))]);
        assert_eq!(latency(State::Connected, &relay), Latency::Measured { ms: 80, device: "a".into(), path: Some("中继") });
    }

    // FP-R196-02：没测到时不给数字。
    #[test]
    fn latency_states_without_a_number() {
        let me = entry("phone", true, true, None, Some(DeviceRole::Member));
        // 列表没等到。
        assert_eq!(view(&facts(), &Runtime::Running, &Core::JoinedPending).latency, Latency::Pending);
        // 在线设备还没有往返时间。
        let no_rtt = core_from_entries(&[me.clone(), timed("a", true, Some(PathKind::Direct), None)]);
        assert_eq!(latency(State::Connected, &no_rtt), Latency::Pending);
        // 没有在线的其他设备；网络里只有本机。
        let offline = core_from_entries(&[me.clone(), timed("a", false, None, None)]);
        assert_eq!(view(&facts(), &Runtime::Running, &offline).latency, Latency::NoPeer);
        assert_eq!(latency(State::Connected, &core_from_entries(&[me])), Latency::NoPeer);
        // VPN 没在跑、在重连、连接中：未连接；VPN 在跑但未入网：未入网。
        let stopped = ShellFacts { service_active: false, ..facts() };
        assert_eq!(view(&stopped, &Runtime::Idle, &joined(1, 1, 1, 0)).latency, Latency::Disconnected);
        assert_eq!(view(&facts(), &exited(), &Core::Unreachable).latency, Latency::Disconnected);
        assert_eq!(view(&facts(), &Runtime::Running, &Core::NotJoined).latency, Latency::NotJoined);
        assert_eq!(serde_json::to_value(Latency::NotJoined).unwrap(), serde_json::json!({ "state": "not_joined" }));
        assert_eq!(view(&facts(), &Runtime::Running, &Core::Unreachable).latency, Latency::Disconnected);
        let json = serde_json::to_value(view(&facts(), &Runtime::Running, &Core::NotJoined)).unwrap();
        assert_eq!(json["latency"], serde_json::json!({ "state": "not_joined" }));
    }
}
