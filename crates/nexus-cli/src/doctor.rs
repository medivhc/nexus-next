use crate::{call, doc, fail_wire, Ctl, Sink, JSON_SCHEMA};
use nexus_core_proto::PathKind;
use nexus_wire::connectivity::{ConnectivityCtl, ConnectivityCtlResponse, PublicRelayFallbackStatus, RelayStatusInfo};
use nexus_wire::enrollment_diagnosis::EnrollmentDiagnosis;
use nexus_wire::{
    CtlRequest, CtlResponse, DevicePaths, ErrorCode, ListEntry, LocalNetworkReport, PathInfo, RouteExplanation, StatusReport, TunReport,
    WIRE_MINOR, WIRE_VERSION,
};
use crate::enrollment_diagnosis::{EnrollmentSnapshot, DiagnosisInput, classify as classify_enrollment, to_check_item};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckStatus {
    Ok,
    /// 提示：给出建议，但不影响总体结论和退出码（例如没有安装守护，R146）。
    Info,
    Warn,
    Fail,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Ok => "ok",
            CheckStatus::Info => "info",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        }
    }

    fn badge(self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Info => "INFO",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckItem {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub suggestion: Option<String>,
}

impl CheckItem {
    fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { name: name.into(), status: CheckStatus::Ok, detail: detail.into(), suggestion: None }
    }

    fn info(name: impl Into<String>, detail: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self { name: name.into(), status: CheckStatus::Info, detail: detail.into(), suggestion: Some(suggestion.into()) }
    }

    fn warn(name: impl Into<String>, detail: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self { name: name.into(), status: CheckStatus::Warn, detail: detail.into(), suggestion: Some(suggestion.into()) }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>, suggestion: impl Into<String>) -> Self {
        Self { name: name.into(), status: CheckStatus::Fail, detail: detail.into(), suggestion: Some(suggestion.into()) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    pub overall: CheckStatus,
    pub checks: Vec<CheckItem>,
    /// R277：入网分阶段诊断结论；未取到上下文时为 `None`。
    pub enrollment: Option<EnrollmentDiagnosis>,
}

pub struct DoctorSnapshot {
    pub cli_version: String,
    pub daemon: Result<StatusReport, String>,
    pub list: Option<Result<Vec<ListEntry>, String>>,
    pub paths: Option<Result<Vec<DevicePaths>, String>>,
    pub tun: Option<Result<Option<TunReport>, String>>,
    pub route_explain: Option<Result<RouteExplanation, String>>,
    /// 本机的守护方式（R146）；`None` 时不检查。
    pub supervisor: Option<crate::autostart::Supervisor>,
    /// 管理设备上的恢复就绪（R144、R145）；不是管理设备时为空。
    pub recovery: Option<nexus_wire::RecoveryReadiness>,
    /// 管理设备上恢复分片的就位情况（R162）；不是管理设备时为空。
    pub recovery_shares: Option<nexus_wire::recovery_shares::RecoverySharesStatus>,
    /// 推送唤醒（R136）的状态；常驻程序不支持时为空。
    pub push: Option<nexus_wire::PushStatus>,
    /// 本机网段自检（R149）：与 Nexus 网段重叠的其他接口和路由。
    pub local_network: Option<Result<LocalNetworkReport, String>>,
    /// 本机中继候选列表（R269）：用于检查是否只有 loopback 或 loopback 实际作 home；取不到时为空。
    pub relays: Option<Result<Vec<RelayStatusInfo>, String>>,
    /// R291：公共中继后备开关/公共 URL 数/接管原因诊断。
    pub public_relay_fallback: Option<Result<PublicRelayFallbackStatus, String>>,
    /// R277：本机入网申请快照；取不到时为 `None`（未向 daemon 查询）。
    pub enrollment: Option<EnrollmentSnapshot>,
    /// 本机连接诊断日志（R174）：日志路径、最近的事件与现在的时间（毫秒）；读不到本人日志时为空。
    pub diag: Option<DiagSnapshot>,
    /// 本机订阅命中摘要（R190）；不知道本机数据目录（agent/远端入口）时为空，不显示这一项。
    pub subscription_hits: Option<crate::proxy_engine::HitsStatsView>,
    /// 常驻程序上次是怎么结束的（R250）；不知道本机数据目录或首次运行时为空。
    pub last_exit: Option<crate::last_exit::LastExit>,
}

/// `nexus doctor` 看的连接诊断日志（R174）。
#[derive(Clone, Debug)]
pub struct DiagSnapshot {
    pub path: std::path::PathBuf,
    pub events: Vec<nexus_fabric::diag::Event>,
    pub now_ms: u64,
}

/// 摘要看最近多久。
const DIAG_WINDOW_MS: u64 = 60 * 60 * 1000;
/// 连接活不过这么久就算“刚连上就断”。
const DIAG_SHORT_LIVED_MS: u64 = 30_000;

/// 最近一小时的断开与崩溃摘要（R174）。
fn check_recent_drops(d: &DiagSnapshot) -> CheckItem {
    use nexus_fabric::diag;
    let since = d.now_ms.saturating_sub(DIAG_WINDOW_MS);
    let where_ = format!("完整记录在 {}", d.path.display());
    let phone = "手机上：Nexus 应用 → 长按图标「诊断日志」（或断连通知里的「诊断」）→ 分享日志";
    let panics: Vec<&diag::Event> = d.events.iter().filter(|e| e.kind == "panic" && e.t >= since).collect();
    if let Some(p) = panics.last() {
        return CheckItem::warn(
            "recent_drops",
            format!("最近一小时核心崩溃 {} 次，最后一次：{} {}", panics.len(), p.str("message").unwrap_or(""), p.str("location").unwrap_or("")),
            format!("把诊断日志发给开发者（{where_}）"),
        );
    }
    let drops = diag::summarize_drops(&d.events, since);
    if drops.is_empty() {
        return CheckItem::ok("recent_drops", "最近一小时没有对端断开或离线");
    }
    let flapping = drops.iter().any(|p| p.drops >= 3 || p.shortest_ms.is_some_and(|ms| ms < DIAG_SHORT_LIVED_MS));
    let detail = drops
        .iter()
        .take(5)
        .map(|p| {
            let lived = p.shortest_ms.map(|ms| format!("，最短只连了 {:.1} 秒", ms as f64 / 1000.0)).unwrap_or_default();
            format!("{} 断开 {} 次{lived}，最后原因：{}", p.peer, p.drops, p.last_reason)
        })
        .collect::<Vec<_>>()
        .join("；");
    let suggestion = format!("{where_}；{phone}；对照两端同一时间的记录找原因");
    if flapping {
        CheckItem::warn("recent_drops", format!("最近一小时连接反复断开：{detail}"), suggestion)
    } else {
        CheckItem::info("recent_drops", format!("最近一小时：{detail}"), suggestion)
    }
}

/// loopback home（R269）：只有 loopback 中继候选，或 home 实际落在 loopback 上时给警告；
/// 外部设备无法经回环地址到达本机，正常非 loopback home 不产生检查项。
fn check_relay_home(relays: &[RelayStatusInfo]) -> Option<CheckItem> {
    let notice = crate::connectivity_cli::loopback_home_notice(relays)?;
    Some(CheckItem::warn(
        // 检查 ID 保留兼容旧脚本；人类可读文本不使用 home/主中继措辞。
        "relay_home",
        notice,
        "配置可被其他设备访问的非回环中继（例如 nexus daemon --relay https://… 或 nexus relay add）；--anchor-dev / 回环中继只用于本机开发",
    ))
}

/// R292：最近一次中继探测的分段摘要（dns/tcp/TLS/转发/overhead；缺项保留 `-`）。
fn check_relay_egress_probe(relays: &[RelayStatusInfo]) -> Option<CheckItem> {
    let latest = relays
        .iter()
        .filter_map(|r| r.last_probe.as_ref().map(|p| (r, p)))
        .max_by_key(|(_, p)| p.at.0)?;
    let (r, p) = latest;
    let mut parts = Vec::new();
    for s in &p.steps {
        let ms = s.elapsed_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "-".into());
        parts.push(format!("{}={} {}", s.name, ms, s.detail));
    }
    Some(CheckItem::ok(
        "relay_egress",
        format!(
            "最近中继探测 {}（{}，{}）：{}",
            r.url,
            if p.ok { "通过" } else { "失败" },
            p.rtt_ms.map(|ms| format!("真实转发往返 {ms}ms")).unwrap_or_else(|| "往返 -".into()),
            parts.join("；")
        ),
    ))
}

/// R291：公共后备状态诊断（开关、公共 URL 数、是否接管/全部不可用/关闭）。
fn check_relay_public_fallback(status: &PublicRelayFallbackStatus) -> CheckItem {
    let mut detail = format!(
        "{}；开关={}，公共后备 URL {} 个，已连接 {} 个，自有候选 {} 个",
        status.notice,
        if status.enabled { "on" } else { "off" },
        status.public_urls,
        status.active_public_urls.len(),
        status.own_candidates
    );
    if status.own_all_failed && status.public_took_over {
        detail.push_str("；原因：自建中继全部不可用，公共后备接管");
    } else if status.all_unavailable {
        detail.push_str("；原因：全部中继不可用");
    } else if !status.enabled {
        detail.push_str("；原因：公共后备已关闭，不自动使用公共中继");
    }
    let suggestion = "完全关闭可在启动时用 nexus daemon --public-relay-fallback off（或环境变量 NEXUS_PUBLIC_RELAY_FALLBACK=off；Android 在连接设置里关闭「公共中继后备」）".to_string();
    if status.all_unavailable || (status.own_all_failed && status.public_took_over) {
        CheckItem::warn("relay_public_fallback", detail, suggestion)
    } else {
        CheckItem::ok("relay_public_fallback", detail)
    }
}

/// 订阅命中摘要（R190）：引擎状态、记录开关、总决策、Top 规则/域名与直连占比（采样）。
fn check_subscription_hits(view: &crate::proxy_engine::HitsStatsView) -> CheckItem {
    if !view.engine_enabled {
        return CheckItem::info(
            "subscription_hits",
            "本地代理引擎未启用，没有订阅命中记录",
            "导入订阅并启用后用 nexus proxy-engine hits / stats 查看规则命中归因",
        );
    }
    let engine = if view.engine_running { "运行中" } else { "已启用但未运行" };
    let recording = if view.recording { "记录开" } else { "记录关" };
    let top_rule = view.rules.first().map(|r| {
        if r.payload.is_empty() {
            format!("{} ×{}", r.rule_type, r.count)
        } else {
            format!("{},{} ×{}", r.rule_type, r.payload, r.count)
        }
    });
    let top_host = view.hosts.first().map(|h| format!("{} ×{}", h.name, h.count));
    let mut detail = format!(
        "代理引擎{engine}，{recording}；总决策 {} 条（采样），直连占比 {:.1}%",
        view.total,
        view.direct_ratio * 100.0
    );
    if let Some(rule) = top_rule {
        detail.push_str(&format!("；Top 规则 {rule}"));
    }
    if let Some(host) = top_host {
        detail.push_str(&format!("；Top 域名 {host}"));
    }
    if view.total == 0 {
        CheckItem::info(
            "subscription_hits",
            detail,
            "产生公网流量后用 nexus proxy-engine hits 查看；记录关闭时先 nexus proxy-engine hits-record on",
        )
    } else {
        CheckItem::ok("subscription_hits", detail)
    }
}

/// 异常结束多久以内算“最近”，要提醒。
const LAST_EXIT_RECENT_MS: u64 = 24 * 60 * 60 * 1000;

/// 常驻程序上次怎么结束（R250）：崩溃循环失败；一天内的异常结束警告；其余只是提示。
fn check_last_exit(e: &crate::last_exit::LastExit, now_ms: u64) -> CheckItem {
    let when = chrono_local(e.at_ms);
    let detail = match &e.detail {
        Some(d) => format!("上次结束：{}（{}，{when}；{d}）", e.reason.label(), e.reason.as_str()),
        None => format!("上次结束：{}（{}，{when}）", e.reason.label(), e.reason.as_str()),
    };
    let suggestion = match e.hint.as_str() {
        "report_bug" => "用 nexus doctor --bundle <文件> 导出证据，附到 issue 里",
        "check_memory" => "看看系统日志里有没有内存不足（OOM）记录，或是否有人手动 kill -9",
        "wait_user:battery_whitelist" => "在手机系统设置里允许 Nexus 自启动，并把电池设为“无限制”",
        _ => "nexus last-exit --all 查看历次结束记录",
    };
    if e.crash_loop {
        return CheckItem::fail("last_exit", format!("{detail}；最近 10 分钟异常结束 {} 次", e.recent_abnormal), suggestion);
    }
    if e.reason.expected() {
        return CheckItem::ok("last_exit", detail);
    }
    if now_ms.saturating_sub(e.detected_ms) <= LAST_EXIT_RECENT_MS {
        CheckItem::warn("last_exit", detail, suggestion)
    } else {
        CheckItem::info("last_exit", detail, suggestion)
    }
}

fn chrono_local(ms: u64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_millis_opt(ms as i64) {
        chrono::LocalResult::Single(t) => t.format("%m-%d %H:%M").to_string(),
        _ => nexus_fabric::diag::utc_time(ms),
    }
}

pub fn evaluate(snap: &DoctorSnapshot) -> DoctorReport {
    let mut checks = Vec::new();
    let local = match &snap.daemon {
        Err(err) => {
            checks.push(CheckItem::fail(
                "daemon",
                format!("连不上本机常驻程序（{err}）"),
                "启动本机常驻程序（nexus daemon &），或确认 --data-dir / NEXUS_DATA_DIR 与常驻程序一致",
            ));
            checks.extend(snap.supervisor.as_ref().map(check_supervisor));
            checks.extend(snap.diag.as_ref().map(check_recent_drops));
            checks.extend(snap.subscription_hits.as_ref().map(check_subscription_hits));
            checks.extend(snap.last_exit.as_ref().map(|e| check_last_exit(e, crate::last_exit::now_ms())));
            return finish(checks, None);
        }
        Ok(st) => st,
    };

    checks.push(check_daemon(local, &snap.cli_version));
    checks.extend(snap.supervisor.as_ref().map(check_supervisor));
    checks.extend(snap.diag.as_ref().map(check_recent_drops));
    checks.extend(snap.subscription_hits.as_ref().map(check_subscription_hits));
    checks.extend(snap.last_exit.as_ref().map(|e| check_last_exit(e, crate::last_exit::now_ms())));
    match &snap.relays {
        Some(Ok(relays)) => {
            checks.extend(check_relay_home(relays));
            checks.extend(check_relay_egress_probe(relays));
        }
        Some(Err(err)) => checks.push(CheckItem::warn(
            "relay_home",
            format!("无法读取中继候选列表（{err}），不能确认中继是否只有回环候选或全部失败"),
            "确认本机常驻程序可响应 nexus relay ls 后重试 nexus doctor",
        )),
        None => {}
    }
    match &snap.public_relay_fallback {
        Some(Ok(status)) => checks.push(check_relay_public_fallback(status)),
        Some(Err(err)) => checks.push(CheckItem::warn(
            "relay_public_fallback",
            format!("无法读取公共中继后备状态（{err}）"),
            "确认本机常驻程序可响应 nexus relay ls 后重试 nexus doctor",
        )),
        None => {}
    }

    let local_version = local.info.as_ref().map(|i| i.version.as_str()).unwrap_or(snap.cli_version.as_str());
    let joined = local.info.as_ref().and_then(|i| i.roster_version).is_some();

    let mut online_peers: Vec<&ListEntry> = Vec::new();
    match &snap.list {
        Some(Ok(entries)) => {
            let mut peers: Vec<&ListEntry> = entries.iter().filter(|e| !e.is_self).collect();
            peers.sort_by(|a, b| a.report.name.cmp(&b.report.name));
            if peers.is_empty() {
                let (detail, suggestion) = if joined {
                    (
                        "名册中只有本机，尚未加入其他设备",
                        "在其他设备上运行 nexus join，再在本机运行 nexus device approve 批准加入",
                    )
                } else {
                    (
                        "本机尚未加入任何网络，没有其他已知设备",
                        "运行 nexus init 建立网络，或运行 nexus join 加入已有网络",
                    )
                };
                checks.push(CheckItem::warn("devices", detail, suggestion));
            } else {
                for peer in &peers {
                    if peer.report.online {
                        if peer.report.degraded {
                            let detail = match peer.report.rtt_ms {
                                Some(ms) => format!("设备 {} 在线但慢（往返 {ms} ms，探针超时但选中路径仍有流量增长）", peer.report.name),
                                None => format!("设备 {} 在线但慢（探针超时但选中路径仍有流量增长）", peer.report.name),
                            };
                            checks.push(CheckItem::warn(
                                format!("device:{}", peer.report.name),
                                detail,
                                format!("网络较慢但连接仍在传输；持续观察或检查 {} 的链路质量", peer.report.name),
                            ));
                        } else {
                            let detail = match peer.report.rtt_ms {
                                Some(ms) => format!("设备 {} 在线（往返 {ms} ms）", peer.report.name),
                                None => format!("设备 {} 在线", peer.report.name),
                            };
                            checks.push(CheckItem::ok(format!("device:{}", peer.report.name), detail));
                        }
                        online_peers.push(peer);
                    } else {
                        checks.push(CheckItem::fail(
                            format!("device:{}", peer.report.name),
                            format!("设备 {} 离线", peer.report.name),
                            format!("确认 {} 已运行 nexus daemon，并检查网络连接或中继设置", peer.report.name),
                        ));
                    }
                }
            }
        }
        Some(Err(err)) => {
            checks.push(CheckItem::warn(
                "devices",
                format!("无法获取设备列表（{err}）"),
                "运行 nexus ls 检查名册与设备可达性",
            ));
        }
        None => {
            checks.push(CheckItem::warn("devices", "未获取到设备列表", "运行 nexus ls 检查设备列表"));
        }
    }

    let path_map: Result<HashMap<&str, &[PathInfo]>, Option<&str>> = match &snap.paths {
        Some(Ok(list)) => Ok(list.iter().map(|d| (d.device.as_str(), d.paths.as_slice())).collect()),
        Some(Err(err)) => Err(Some(err.as_str())),
        None => Err(None),
    };
    for peer in &online_peers {
        checks.push(check_peer_path(peer, &path_map));
    }

    checks.push(check_version(local_version, &online_peers));
    checks.push(check_name_resolution(&snap.tun, &snap.route_explain, online_peers.first().map(|p| p.report.name.as_str()).unwrap_or(&local.name)));
    if let Some(r) = &snap.recovery {
        checks.push(check_recovery(r));
    }
    if let Some(st) = snap.recovery_shares.as_ref().filter(|st| st.admin) {
        checks.push(check_recovery_shares(st));
    }
    if let Some(p) = &snap.push {
        checks.extend(check_push(p));
    }
    checks.push(check_tun_net(&snap.local_network));

    let diagnosis = snap.enrollment.as_ref().map(|snapshot| {
        classify_enrollment(&DiagnosisInput {
            snapshot: snapshot.clone(),
            joined,
            now_ms: crate::last_exit::now_ms(),
        })
    });
    if let Some(d) = &diagnosis {
        checks.push(to_check_item(d));
    }

    finish(checks, diagnosis)
}

/// 推送唤醒（R136）：最近一次推送失败为警告（推送不可用，但审批结果不变）；审批设备没登记推送只是提示。
/// 没有任何审批设备、本机也没打开推送时不出现。
fn check_push(p: &nexus_wire::PushStatus) -> Vec<CheckItem> {
    let official = if p.official_relay_deployed { "" } else { "；官方推送中继未部署，线上默认不可用，需自建 UnifiedPush 服务器（例如 ntfy）" };
    let mut checks = Vec::new();
    for t in &p.targets {
        let name = format!("push:{}", t.device);
        // 网页推送（R173）：浏览器的 Web Push 订阅，设备名写作 `web:<通行密钥>`。
        if let Some(label) = t.device.strip_prefix("web:") {
            checks.push(match &t.last {
                Some(l) if !l.ok => CheckItem::warn(
                    name,
                    format!(
                        "推送不可用：最近一次发给网页登录 {label} 的网页推送失败（{}）。审批照常进行：网页只在打开时看到待办，没人裁决仍按超时拒绝",
                        l.detail
                    ),
                    format!("检查本机能否连上浏览器的推送服务 {}；或在网页门户里关闭再打开推送通知", t.endpoint_host),
                ),
                Some(l) => CheckItem::ok(name, format!("网页登录 {label} 已打开推送通知；{}", l.detail)),
                None => CheckItem::ok(
                    name,
                    format!("网页登录 {label} 已打开推送通知（推送服务 {}），还没有发过推送（未测）", t.endpoint_host),
                ),
            });
            continue;
        }
        match &t.last {
            Some(l) if !l.ok => checks.push(CheckItem::warn(
                name,
                format!(
                    "推送不可用：最近一次发给审批设备 {} 的推送失败（{}）。审批照常进行：{} 只在 App 运行时收到审批单，没人裁决仍按超时拒绝",
                    t.device, l.detail, t.device
                ),
                format!("检查推送中继 {} 是否可达（自建 ntfy 是否在运行）{official}；或在 {} 上关闭再打开推送唤醒", t.endpoint_host, t.device),
            )),
            Some(l) => checks.push(CheckItem::ok(name, format!("审批设备 {} 已登记推送唤醒；{}", t.device, l.detail))),
            None => checks.push(CheckItem::ok(
                name,
                format!("审批设备 {} 已登记推送唤醒（推送中继 {}），还没有发过推送（未测）", t.device, t.endpoint_host),
            )),
        }
    }
    if !p.approvers_without_push.is_empty() {
        checks.push(CheckItem::info(
            "push",
            format!(
                "推送不可用：审批设备 {} 没有登记推送唤醒，App 不在运行时收不到审批单和问题（没人裁决按超时拒绝）",
                p.approvers_without_push.join("、")
            ),
            format!("可选：在这些设备上打开推送唤醒（Android：安全设置 → 推送唤醒，需要 UnifiedPush 分发器）{official}"),
        ));
    }
    if p.enabled {
        let failed: Vec<String> =
            p.nodes.iter().filter_map(|n| n.error.as_ref().map(|e| format!("{}（{e}）", n.node))).collect();
        let ok = p.nodes.iter().filter(|n| n.registered).count();
        let detail = format!("本机已打开推送唤醒（推送中继 {}），在 {ok} 台设备上登记", p.endpoint_host.as_deref().unwrap_or("?"));
        if failed.is_empty() {
            checks.push(CheckItem::ok("push:self", detail));
        } else {
            checks.push(CheckItem::info(
                "push:self",
                format!("{detail}；没登记上：{}", failed.join("、")),
                "只有本机是其审批设备的设备才接受登记；连不上的设备在名册变化或常驻程序重启后自动补登记",
            ));
        }
    }
    checks
}

/// 恢复就绪（R144、R145）：没有确认抄写记为警告，给出与 `nexus status` 相同的下一步。
fn check_recovery(r: &nexus_wire::RecoveryReadiness) -> CheckItem {
    use nexus_wire::RecoveryCheck;
    let detail = match r.state {
        RecoveryCheck::Confirmed => "恢复码已确认抄写",
        RecoveryCheck::Skipped => "恢复码跳过了抄写校验，不确定是否已离线保存",
        RecoveryCheck::Unconfirmed => "恢复码尚未确认抄写",
        RecoveryCheck::Unknown => "不知道恢复码是否已保存（旧版本生成的）",
    };
    match crate::recovery_next_step(r.state) {
        None => CheckItem::ok("recovery", detail),
        Some(next) => CheckItem::warn("recovery", detail, next),
    }
}

/// 恢复分片就位（R162）：已确认放置的片数达到阈值且没有因根轮换失效为 ok；不够或已失效为警告；
/// 没有分发过只是提示（分片是可选的第二条恢复路径，不影响总体结论）。
fn check_recovery_shares(st: &nexus_wire::recovery_shares::RecoverySharesStatus) -> CheckItem {
    let Some(d) = &st.distribution else {
        return CheckItem::info(
            "recovery_shares",
            "没有分发恢复分片（可选的第二条恢复路径）",
            "可选：nexus recovery shares create --threshold 2 --to <设备>,<设备>,<设备>",
        );
    };
    let detail = format!("恢复分片已确认放置 {}/{} 片（还原需要 {} 片）", d.placed(), d.holders.len(), d.threshold);
    match crate::recovery_shares_cli::next_step(d) {
        Some(next) if d.stale || d.placed() < d.threshold => CheckItem::warn("recovery_shares", detail, next),
        _ => CheckItem::ok("recovery_shares", detail),
    }
}

fn finish(checks: Vec<CheckItem>, enrollment: Option<EnrollmentDiagnosis>) -> DoctorReport {
    let overall = match checks.iter().map(|c| c.status).max().unwrap_or(CheckStatus::Ok) {
        CheckStatus::Info => CheckStatus::Ok,
        s => s,
    };
    DoctorReport { overall, checks, enrollment }
}

/// 守护方式（R146）：没有守护、或用户级 systemd 没开 linger 时给出提示，不影响总体结论。
fn check_supervisor(sup: &crate::autostart::Supervisor) -> CheckItem {
    match &sup.definition {
        None => CheckItem::info(
            "supervisor",
            "常驻程序没有交给系统服务管理器：退出或崩溃后不会自动重启，开机也不会自启",
            "nexus daemon install（装在当前账号下；无头服务器或要 root 的功能用 sudo nexus daemon install --system）",
        ),
        Some(p) if !sup.next_steps.is_empty() => CheckItem::info(
            "supervisor",
            format!("守护方式 {}（{}），但这个账号没开 linger：没有登录会话时服务不运行", sup.manager, p.display()),
            sup.next_steps.join("；"),
        ),
        Some(p) => CheckItem::ok("supervisor", format!("守护方式 {}（{}）", sup.manager, p.display())),
    }
}

fn check_daemon(local: &StatusReport, cli_version: &str) -> CheckItem {
    let Some(info) = &local.info else {
        return CheckItem::warn("daemon", "本机常驻程序可达，但未返回版本信息", "运行 nexus status 检查本机常驻程序状态");
    };
    if info.version != cli_version {
        return CheckItem::warn(
            "daemon",
            format!("本机 {} 常驻程序可达，但版本 {} 与命令行 {} 不一致", local.name, info.version, cli_version),
            "重启或升级本机常驻程序，使常驻程序与命令行版本一致（nexus upgrade）",
        );
    }
    CheckItem::ok(
        "daemon",
        format!("本机 {} 常驻程序可达，版本 {}（协议 {WIRE_VERSION}.{WIRE_MINOR}）", local.name, info.version),
    )
}

fn check_peer_path(peer: &ListEntry, path_map: &Result<HashMap<&str, &[PathInfo]>, Option<&str>>) -> CheckItem {
    let name = &peer.report.name;
    let check_name = format!("path:{name}");

    match path_map {
        Ok(map) => {
            if let Some(paths) = map.get(name.as_str()).filter(|p| !p.is_empty()) {
                return evaluate_detailed_paths(&check_name, name, paths);
            }
            evaluate_summary_path(&check_name, name, peer.report.path, peer.report.rtt_ms, None)
        }
        Err(reason) => evaluate_summary_path(&check_name, name, peer.report.path, peer.report.rtt_ms, *reason),
    }
}

fn evaluate_detailed_paths(check_name: &str, device: &str, paths: &[PathInfo]) -> CheckItem {
    let total = paths.len();
    let direct_count = paths.iter().filter(|p| p.kind == PathKind::Direct).count();
    let metered_count = paths.iter().filter(|p| p.metered).count();
    let unmetered_count = total - metered_count;
    let min_rtt_ms = paths.iter().map(|p| p.rtt_us).min().unwrap_or(0) as f64 / 1000.0;

    if direct_count > 0 && unmetered_count > 0 {
        let metered_note = if metered_count > 0 { format!("，含 {metered_count} 条计费路径") } else { String::new() };
        return CheckItem::ok(
            check_name,
            format!("直连（共 {total} 条路径，直连 {direct_count} 条{metered_note}，最低往返 {min_rtt_ms:.1} ms）"),
        );
    }
    if direct_count > 0 {
        return CheckItem::warn(
            check_name,
            format!("直连但全部 {total} 条路径均标记为计费（最低往返 {min_rtt_ms:.1} ms）"),
            "计费路径不承担批量传输；接入非计费网络或运行 nexus iface 调整计费标记",
        );
    }
    let metered_note = if metered_count > 0 { format!("，含 {metered_count} 条计费路径") } else { String::new() };
    CheckItem::warn(
        check_name,
        format!("仅经中继连接（{total} 条路径{metered_note}，最低往返 {min_rtt_ms:.1} ms）"),
        format!("运行 nexus path {device} 查看路径详情；若两端均在对称 NAT 后，可将锚点或中继部署在更近位置"),
    )
}

fn evaluate_summary_path(
    check_name: &str,
    device: &str,
    kind: Option<PathKind>,
    rtt_ms: Option<u64>,
    paths_err: Option<&str>,
) -> CheckItem {
    let rtt_note = rtt_ms.map(|ms| format!("，往返 {ms} ms")).unwrap_or_default();
    if let Some(err) = paths_err {
        let base = match kind {
            Some(PathKind::Direct) => format!("直连{rtt_note}，但无法读取多路径与计费明细（{err}）"),
            Some(PathKind::Relay) => format!("经中继连接{rtt_note}，且无法读取多路径与计费明细（{err}）"),
            None => format!("无法读取路径明细（{err}）"),
        };
        return CheckItem::warn(check_name, base, format!("运行 nexus path {device} 检查连接路径"));
    }
    match kind {
        Some(PathKind::Direct) => CheckItem::ok(check_name, format!("直连{rtt_note}")),
        Some(PathKind::Relay) => CheckItem::warn(
            check_name,
            format!("经中继连接{rtt_note}"),
            format!("运行 nexus path {device} 查看路径详情；若打洞失败可就近部署锚点或中继"),
        ),
        None => CheckItem::warn(
            check_name,
            "设备在线但未获取到路径类型信息",
            format!("运行 nexus status {device} 或 nexus path {device} 确认连接路径"),
        ),
    }
}

fn check_version(local_version: &str, online_peers: &[&ListEntry]) -> CheckItem {
    if online_peers.is_empty() {
        return CheckItem::warn(
            "version",
            format!("没有在线的对端设备，无法核对版本兼容性（本机 {local_version}，协议 {WIRE_VERSION}.{WIRE_MINOR}）"),
            "待其他设备上线后重新运行 nexus doctor",
        );
    }

    let local_parsed = parse_semver(local_version);
    let mut older = Vec::new();
    let mut newer = Vec::new();
    let mut other = Vec::new();

    for peer in online_peers {
        let name = peer.report.name.as_str();
        let Some(info) = &peer.report.info else {
            other.push(format!("{name}（未返回版本）"));
            continue;
        };
        if info.version == local_version {
            continue;
        }
        match (parse_semver(&info.version), local_parsed) {
            (Some(pv), Some(lv)) => match pv.cmp(&lv) {
                Ordering::Less => older.push((name, info.version.as_str())),
                Ordering::Greater => newer.push((name, info.version.as_str())),
                Ordering::Equal => other.push(format!("{name}({})", info.version)),
            },
            _ => other.push(format!("{name}({})", info.version)),
        }
    }

    if older.is_empty() && newer.is_empty() && other.is_empty() {
        return CheckItem::ok(
            "version",
            format!("所有在线设备版本一致（{local_version}，协议 {WIRE_VERSION}.{WIRE_MINOR}）"),
        );
    }

    let mut details = Vec::new();
    let mut suggestions = Vec::new();
    if !older.is_empty() {
        let list = older.iter().map(|(n, v)| format!("{n}({v})")).collect::<Vec<_>>().join("、");
        let names = older.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(",");
        details.push(format!("较旧设备：{list}"));
        suggestions.push(format!("升级较旧设备：nexus upgrade --to {names} --file <新版本>"));
    }
    if !newer.is_empty() {
        let list = newer.iter().map(|(n, v)| format!("{n}({v})")).collect::<Vec<_>>().join("、");
        details.push(format!("较新设备：{list}"));
        suggestions.push("升级本机以匹配较新设备：nexus upgrade --file <新版本>".to_string());
    }
    if !other.is_empty() {
        details.push(format!("版本差异：{}", other.join("、")));
        if suggestions.is_empty() {
            suggestions.push("统一本机与对端版本：nexus upgrade --file <新版本>".to_string());
        }
    }

    CheckItem::warn(
        "version",
        format!("本机 {local_version}（协议 {WIRE_VERSION}.{WIRE_MINOR}），{}", details.join("；")),
        suggestions.join("；"),
    )
}

fn check_name_resolution(
    tun: &Option<Result<Option<TunReport>, String>>,
    route_explain: &Option<Result<RouteExplanation, String>>,
    probe_device: &str,
) -> CheckItem {
    let probe = format!("probe.{probe_device}.internal:80");
    match route_explain {
        Some(Ok(RouteExplanation::Service { .. })) => match tun {
            Some(Ok(Some(t))) => CheckItem::ok(
                "name_resolution",
                format!("完整节点名字服务可用（DNS {}，网卡 {}，网段 {}），.internal 服务路由正常", t.dns, t.name, t.net),
            ),
            Some(Ok(None)) => CheckItem::ok(
                "name_resolution",
                ".internal 服务名字路由可用（未启用 --tun 完整节点内置 DNS）",
            ),
            Some(Err(err)) => CheckItem::warn(
                "name_resolution",
                format!(".internal 服务路由可用，但无法查询完整节点 DNS 状态（{err}）"),
                "运行 nexus status 检查完整节点虚拟网卡与 DNS 状态",
            ),
            None => CheckItem::warn(
                "name_resolution",
                ".internal 服务路由可用，但未获取到完整节点 DNS 状态",
                "运行 nexus status 检查完整节点虚拟网卡与 DNS 状态",
            ),
        },
        Some(Ok(_)) => CheckItem::fail(
            "name_resolution",
            format!(".internal 服务名字路由判定异常（{probe} 未解析为服务路由）"),
            format!("运行 nexus route ls 和 nexus route explain {probe} 检查路由规则"),
        ),
        Some(Err(err)) => CheckItem::warn(
            "name_resolution",
            format!("当前控制面无法验证 .internal 名字解析（{err}）"),
            format!("运行 nexus route explain {probe} 排查路由与名字解析"),
        ),
        None => CheckItem::warn(
            "name_resolution",
            "未获取到名字解析与路由诊断数据",
            format!("运行 nexus route explain {probe} 排查路由与名字解析"),
        ),
    }
}

/// Nexus 的 TUN 网段与系统里其他接口、路由（例如 Clash/Mihomo TUN 的 198.18.0.0/15）是否重叠（R149）。
fn check_tun_net(local: &Option<Result<LocalNetworkReport, String>>) -> CheckItem {
    const NAME: &str = "tun_net";
    let l = match local {
        Some(Ok(l)) => l,
        Some(Err(err)) => {
            return CheckItem::warn(NAME, format!("无法读取本机网段自检（{err}）"), "运行 nexus status 查看本机网络自检；常驻程序较旧时先升级");
        }
        None => return CheckItem::warn(NAME, "未获取到本机网段自检", "运行 nexus status 查看本机网络自检"),
    };
    let who = l.conflicts.iter().map(|c| format!("{} {}", c.iface, c.net)).collect::<Vec<_>>().join("、");
    match (&l.tun, l.conflicts.is_empty()) {
        (Some(t), true) => CheckItem::ok(NAME, format!("完整节点网段 {}（名字服务 {}）没有与系统里其他接口或路由重叠", t.net, t.dns)),
        (Some(t), false) => CheckItem::warn(
            NAME,
            format!("完整节点网段 {} 与系统里其他接口或路由重叠：{who}（常见于 Clash/Mihomo 的 TUN 与 fake-ip）", t.net),
            "给 Nexus 换一个不重叠的网段后重启常驻程序（daemon --tun-net，例如 10.233.0.0/16），或调整 Clash 的 fake-ip-range；不要同时让两者接管 198.18.0.0/15",
        ),
        (None, true) => CheckItem::ok(NAME, "未启用完整节点（TUN）；默认网段 198.18.0.0/16 没有被其他接口或路由占用"),
        (None, false) => CheckItem::ok(
            NAME,
            format!("未启用完整节点（TUN）；本机的 198.18.x.x 来自 {who}，不是 Nexus 分配的（启用完整节点时用 --tun-net 避开）"),
        ),
    }
}

fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn exit_code(report: &DoctorReport) -> i32 {
    if report.overall == CheckStatus::Fail { 1 } else { 0 }
}

pub fn format_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    let mut ok = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;
    let mut info = 0usize;

    for item in &report.checks {
        match item.status {
            CheckStatus::Ok => ok += 1,
            CheckStatus::Info => info += 1,
            CheckStatus::Warn => warn += 1,
            CheckStatus::Fail => fail += 1,
        }
        // JSON/脚本兼容保留检查 ID `relay_home`，但人类可读文本不使用 home 措辞。
        let display_name = if item.name == "relay_home" { "relay_loopback" } else { item.name.as_str() };
        out.push_str(&format!("[{:<4}] {:<18} {}\n", item.status.badge(), display_name, item.detail));
        if let Some(suggestion) = &item.suggestion {
            out.push_str(&format!("       建议：{suggestion}\n"));
        }
    }
    let info = if info > 0 { format!("，提示 {info}") } else { String::new() };
    out.push_str(&format!("汇总：{}（通过 {ok}，警告 {warn}，失败 {fail}{info}）\n", report.overall.as_str()));
    out
}

pub fn format_json(report: &DoctorReport) -> String {
    let checks: Vec<Value> = report
        .checks
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "status": c.status.as_str(),
                "detail": c.detail,
                "suggestion": c.suggestion,
            })
        })
        .collect();
    let enrollment: Value = report
        .enrollment
        .as_ref()
        .map(|d| serde_json::to_value(d).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    doc(json!({
        "schema": JSON_SCHEMA,
        "overall": report.overall.as_str(),
        "checks": checks,
        "enrollment": enrollment,
    }))
}

pub async fn run<C: Ctl, K: Sink>(ctl: &C, json_out: bool, sink: &mut K) -> i32 {
    run_with(ctl, json_out, None, sink).await
}

/// `bundle` 给出时另外把证据包（R250）写到那个文件。
pub async fn run_with<C: Ctl, K: Sink>(ctl: &C, json_out: bool, bundle: Option<&std::path::Path>, sink: &mut K) -> i32 {
    let data_dir = ctl.diag_log().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    let last_exit = ctl.exit_records_dir().as_deref().and_then(crate::last_exit::latest);
    if let Some(out) = bundle {
        let Some(dir) = data_dir.as_deref() else {
            sink.err(format!("{}\n", json!({ "error": "denied", "message": "只有本人能导出证据包（agent 读不到本机数据目录）" })).as_bytes());
            return crate::EXIT_DENIED;
        };
        let text = serde_json::to_string_pretty(&crate::last_exit::bundle(dir)).unwrap_or_default();
        if let Err(e) = std::fs::write(out, text) {
            sink.err(format!("{}\n", json!({ "error": "internal", "message": format!("写不了 {}：{e}", out.display()) })).as_bytes());
            return crate::EXIT_INTERNAL;
        }
    }
    // R190：diag 日志的父目录就是本机数据目录，订阅命中快照也读那里（与 proxy-engine CLI 一致直读）。
    let subscription_hits = ctl
        .diag_log()
        .and_then(|path| path.parent().map(crate::proxy_engine::hits_stats_sync));
    let diag = ctl.diag_log().filter(|p| p.exists() || nexus_fabric::diag::rotated(p).exists()).map(|path| DiagSnapshot {
        events: nexus_fabric::diag::read(&path, 5000),
        path,
        now_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64),
    });
    let daemon = match call(ctl, CtlRequest::Status).await {
        Ok(CtlResponse::Status(st)) => Ok(st),
        Ok(CtlResponse::Error(e)) if e.code == ErrorCode::Denied => return fail_wire(sink, &e),
        Ok(CtlResponse::Error(e)) => Err(e.message),
        Ok(_) => Err("常驻程序的回应无法理解".to_string()),
        Err(e) => Err(e.to_string()),
    };

    let snap = match daemon {
        Err(err) => DoctorSnapshot {
            cli_version: env!("CARGO_PKG_VERSION").to_string(),
            daemon: Err(err),
            list: None,
            paths: None,
            tun: None,
            route_explain: None,
            supervisor: Some(crate::autostart::supervisor()),
            recovery: None,
            recovery_shares: None,
            push: None,
            local_network: None,
            relays: None,
            public_relay_fallback: None,
            enrollment: None,
            diag,
            subscription_hits: subscription_hits.clone(),
            last_exit: last_exit.clone(),
        },
        Ok(st) => {
            let list = match call(ctl, CtlRequest::List).await {
                Ok(CtlResponse::List(entries)) => Ok(entries),
                Ok(CtlResponse::Error(e)) => Err(e.message),
                Ok(_) => Err("常驻程序的回应无法理解".to_string()),
                Err(e) => Err(e.to_string()),
            };
            let paths = match call(ctl, CtlRequest::Paths { device: None }).await {
                Ok(CtlResponse::Paths(p)) => Ok(p),
                Ok(CtlResponse::Error(e)) if e.code == ErrorCode::InvalidState => Ok(Vec::new()),
                Ok(CtlResponse::Error(e)) => Err(e.message),
                Ok(_) => Err("常驻程序的回应无法理解".to_string()),
                Err(e) => Err(e.to_string()),
            };
            let tun = match call(ctl, CtlRequest::TunShow).await {
                Ok(CtlResponse::Tun(t)) => Ok(t),
                Ok(CtlResponse::Error(e)) => Err(e.message),
                Ok(_) => Err("常驻程序的回应无法理解".to_string()),
                Err(e) => Err(e.to_string()),
            };
            let probe_device = list
                .as_ref()
                .ok()
                .and_then(|entries| {
                    entries
                        .iter()
                        .filter(|e| !e.is_self)
                        .map(|e| e.report.name.as_str())
                        .min()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or(if st.name.is_empty() { "self" } else { st.name.as_str() })
                .to_string();
            let route_explain = match call(ctl, CtlRequest::RouteExplain { target: format!("probe.{probe_device}.internal:80") }).await {
                Ok(CtlResponse::Explained(ex)) => Ok(ex),
                Ok(CtlResponse::Error(e)) => Err(e.message),
                Ok(_) => Err("常驻程序的回应无法理解".to_string()),
                Err(e) => Err(e.to_string()),
            };
            let recovery = match call(ctl, CtlRequest::RecoveryStatus).await {
                Ok(CtlResponse::RecoveryReadiness(r)) => r,
                _ => None,
            };
            let recovery_shares = match call(ctl, CtlRequest::RecoverySharesStatus).await {
                Ok(CtlResponse::RecoverySharesStatus(st)) => Some(st),
                _ => None,
            };
            let push = match call(ctl, CtlRequest::PushStatus).await {
                Ok(CtlResponse::PushStatus(p)) => Some(p),
                _ => None,
            };
                        let local_network = match call(ctl, CtlRequest::LocalNetwork).await {
                Ok(CtlResponse::LocalNetwork(l)) => Ok(l),
                Ok(CtlResponse::Error(e)) => Err(e.message),
                Ok(_) => Err("常驻程序的回应无法理解".to_string()),
                Err(e) => Err(e.to_string()),
            };
            let relays = match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::RelayList)).await {
                Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::Relays(list))) => Some(Ok(list)),
                Ok(CtlResponse::Error(e)) => Some(Err(e.message)),
                Ok(_) => Some(Err("常驻程序的回应无法理解".to_string())),
                Err(e) => Some(Err(e.to_string())),
            };
            let public_relay_fallback = match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::PublicRelayFallbackStatus)).await {
                Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::PublicRelayFallback(st))) => Some(Ok(st)),
                Ok(CtlResponse::Error(e)) => Some(Err(e.message)),
                Ok(_) => Some(Err("常驻程序的回应无法理解".to_string())),
                Err(e) => Some(Err(e.to_string())),
            };
            // R277：只查询本机入网申请记录；无法取得记录时标明未知。
            let enrollment = match call(ctl, CtlRequest::EnrollmentStatus { request_id: None }).await {
                Ok(CtlResponse::EnrollmentRequest(rep)) => Some(EnrollmentSnapshot::Record(Box::new(rep))),
                Ok(CtlResponse::Error(e)) if e.code == ErrorCode::NotFound => Some(EnrollmentSnapshot::Idle),
                Ok(CtlResponse::Error(e)) => Some(EnrollmentSnapshot::Error(e.message)),
                Ok(_) => Some(EnrollmentSnapshot::Error("常驻程序的回应无法理解".to_string())),
                Err(e) => Some(EnrollmentSnapshot::Error(e.to_string())),
            };
            DoctorSnapshot {
                recovery,
                recovery_shares,
                push,
                local_network: Some(local_network),
                relays,
                public_relay_fallback,
                enrollment,
                diag,
                subscription_hits,
                last_exit,
                cli_version: env!("CARGO_PKG_VERSION").to_string(),
                daemon: Ok(st),
                list: Some(list),
                paths: Some(paths),
                tun: Some(tun),
                route_explain: Some(route_explain),
                supervisor: Some(crate::autostart::supervisor()),
            }
        }
    };

    let report = evaluate(&snap);
    let rendered = if json_out {
        let mut v: Value = serde_json::from_str(&format_json(&report)).unwrap_or(Value::Null);
        // 给 agent：上次结束的完整结论（固定英文枚举 reason / hint，以及恢复与没恢复的东西）。
        v["last_exit"] = snap.last_exit.as_ref().map_or(Value::Null, crate::last_exit::LastExit::to_json);
        if let Some(out) = bundle {
            v["bundle"] = json!(out.display().to_string());
        }
        format!("{v}\n")
    } else {
        let mut t = format_text(&report);
        if let Some(out) = bundle {
            t.push_str(&format!("证据包已写到 {}\n", out.display()));
        }
        t
    };
    sink.out(rendered.as_bytes());
    exit_code(&report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::roster::DeviceRole;
    use nexus_core_proto::{NodeId, NodeInfo, Timestamp};
    use nexus_wire::enrollment_diagnosis::EnrollmentStage;

    fn status_report(name: &str, version: Option<&str>, online: bool, path: Option<PathKind>, rtt_ms: Option<u64>, joined: bool) -> StatusReport {
        StatusReport {
            name: name.into(),
            node_id: NodeId([name.len() as u8; 32]),
            info: version.map(|v| NodeInfo {
                node_id: NodeId([name.len() as u8; 32]),
                name: name.into(),
                version: v.into(),
                started_at: Timestamp(1_000),
                now: Timestamp(5_000),
                roster_version: joined.then_some(2),
            }),
            online,
            rtt_ms,
            path,
            role: joined.then_some(DeviceRole::Member),
            profile: None,
            last_seen: None,
            degraded: false,
        }
    }

    fn healthy_snapshot() -> DoctorSnapshot {
        let local = status_report("laptop", Some("0.1.0"), true, None, None, true);
        let peer = status_report("home", Some("0.1.0"), true, Some(PathKind::Direct), Some(4), true);
        DoctorSnapshot {
            cli_version: "0.1.0".into(),
            daemon: Ok(local.clone()),
            list: Some(Ok(vec![
                ListEntry { report: local, is_self: true },
                ListEntry { report: peer, is_self: false },
            ])),
            paths: Some(Ok(vec![DevicePaths { device: "home".into(), paths: vec![] }])),
            tun: Some(Ok(None)),
            route_explain: Some(Ok(RouteExplanation::Service { device: "home".into(), service: "probe".into() })),
            supervisor: None,
            recovery: None,
            recovery_shares: None,
            push: None,
            local_network: Some(Ok(LocalNetworkReport { tun: None, listeners: vec![], notes: vec![], conflicts: vec![] })),
            relays: None,
            public_relay_fallback: None,
            enrollment: None,
            diag: None,
            subscription_hits: None,
            last_exit: None,
        }
    }

    #[test]
    fn healthy_network_reports_ok_and_exit_zero() {
        let report = evaluate(&healthy_snapshot());
        assert_eq!(report.overall, CheckStatus::Ok);
        assert_eq!(exit_code(&report), 0);
        assert!(report.checks.iter().all(|c| c.status == CheckStatus::Ok && c.suggestion.is_none()));

        let json: Value = serde_json::from_str(&format_json(&report)).unwrap();
        assert_eq!(json["schema"], JSON_SCHEMA);
        assert_eq!(json["overall"], "ok");
        assert_eq!(json["checks"].as_array().unwrap().len(), 6);

        let text = format_text(&report);
        assert!(text.contains("汇总：ok（通过 6，警告 0，失败 0）"), "{text}");
    }

    #[test]
    fn subscription_hits_summary_names_engine_top_rule_and_direct_ratio() {
        // covers: R190
        let view = crate::proxy_engine::HitsStatsView {
            engine_enabled: true,
            engine_running: true,
            recording: true,
            total: 4,
            direct: 1,
            proxy: 3,
            reject: 0,
            direct_ratio: 0.25,
            proxy_ratio: 0.75,
            reject_ratio: 0.0,
            upload: 10,
            download: 20,
            rules: vec![crate::proxy_engine::RuleHitAgg {
                rule_type: "DOMAIN-SUFFIX".into(),
                payload: "example.com".into(),
                count: 3,
                ..Default::default()
            }],
            hosts: vec![crate::proxy_engine::NameHitAgg {
                name: "www.example.com".into(),
                count: 3,
                ..Default::default()
            }],
            groups: vec![],
            nodes: vec![],
            never_hit: None,
            all_rules: None,
        };
        let item = check_subscription_hits(&view);
        assert_eq!(item.status, CheckStatus::Ok);
        assert!(item.detail.contains("运行中") && item.detail.contains("记录开"), "{}", item.detail);
        assert!(item.detail.contains("总决策 4 条") && item.detail.contains("直连占比 25.0%"), "{}", item.detail);
        assert!(item.detail.contains("DOMAIN-SUFFIX,example.com ×3"), "{}", item.detail);
        assert!(item.detail.contains("www.example.com ×3"), "{}", item.detail);

        let mut disabled = view.clone();
        disabled.engine_enabled = false;
        disabled.engine_running = false;
        let item = check_subscription_hits(&disabled);
        assert_eq!(item.status, CheckStatus::Info);
        assert!(item.detail.contains("未启用"), "{}", item.detail);
    }

    #[test]
    fn unreachable_daemon_fails_with_nonzero_exit() {
        let snap = DoctorSnapshot {
            cli_version: "0.1.0".into(),
            daemon: Err("connection refused".into()),
            list: None,
            paths: None,
            tun: None,
            route_explain: None,
            supervisor: None,
            recovery: None,
            recovery_shares: None,
            push: None,
            local_network: None,
            relays: None,
            public_relay_fallback: None,
            enrollment: None,
            diag: None,
            subscription_hits: None,
            last_exit: None,
        };
        let report = evaluate(&snap);
        assert_eq!(report.overall, CheckStatus::Fail);
        assert_eq!(exit_code(&report), 1);
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].name, "daemon");
        assert_eq!(report.checks[0].status, CheckStatus::Fail);
        assert!(report.checks[0].suggestion.is_some());
    }

    #[test]
    fn warn_only_keeps_exit_code_zero() {
        let mut snap = healthy_snapshot();
        snap.cli_version = "0.2.0".into();
        let report = evaluate(&snap);
        assert_eq!(report.overall, CheckStatus::Warn);
        assert_eq!(exit_code(&report), 0);
        let daemon = report.checks.iter().find(|c| c.name == "daemon").unwrap();
        assert_eq!(daemon.status, CheckStatus::Warn);
        assert!(daemon.suggestion.is_some());
    }

    #[test]
    fn offline_peer_marks_device_fail_and_omits_path_check() {
        let mut snap = healthy_snapshot();
        let local = status_report("laptop", Some("0.1.0"), true, None, None, true);
        let home = status_report("home", Some("0.1.0"), true, Some(PathKind::Direct), Some(3), true);
        let office = status_report("office", None, false, None, None, true);
        snap.list = Some(Ok(vec![
            ListEntry { report: local, is_self: true },
            ListEntry { report: office, is_self: false },
            ListEntry { report: home, is_self: false },
        ]));

        let report = evaluate(&snap);
        assert_eq!(report.overall, CheckStatus::Fail);
        assert_eq!(exit_code(&report), 1);

        let office_item = report.checks.iter().find(|c| c.name == "device:office").unwrap();
        assert_eq!(office_item.status, CheckStatus::Fail);
        assert!(office_item.suggestion.as_deref().unwrap().contains("office"));
        assert!(report.checks.iter().all(|c| c.name != "path:office"));
        assert_eq!(report.checks.iter().find(|c| c.name == "path:home").unwrap().status, CheckStatus::Ok);
    }

    #[test]
    fn paths_handle_multipath_metered_and_relay_only() {
        let path = |kind: PathKind, rtt_us: u64, metered: bool| PathInfo {
            local: "10.0.0.1".into(),
            remote: "10.0.0.2:4433".into(),
            kind,
            rtt_us,
            tx_bytes: 100,
            rx_bytes: 100,
            lost_packets: 0,
            metered,
        };

        let mut mixed = healthy_snapshot();
        mixed.paths = Some(Ok(vec![DevicePaths {
            device: "home".into(),
            paths: vec![path(PathKind::Direct, 5_000, false), path(PathKind::Direct, 12_000, true)],
        }]));
        let r = evaluate(&mixed);
        let p = r.checks.iter().find(|c| c.name == "path:home").unwrap();
        assert_eq!(p.status, CheckStatus::Ok);
        assert!(p.detail.contains("共 2 条路径") && p.detail.contains("含 1 条计费路径"), "{}", p.detail);

        let mut all_metered = healthy_snapshot();
        all_metered.paths = Some(Ok(vec![DevicePaths {
            device: "home".into(),
            paths: vec![path(PathKind::Direct, 8_000, true)],
        }]));
        let r = evaluate(&all_metered);
        assert_eq!(r.overall, CheckStatus::Warn);
        assert_eq!(exit_code(&r), 0);
        assert_eq!(r.checks.iter().find(|c| c.name == "path:home").unwrap().status, CheckStatus::Warn);

        let mut relay_only = healthy_snapshot();
        relay_only.paths = Some(Ok(vec![DevicePaths {
            device: "home".into(),
            paths: vec![path(PathKind::Relay, 45_000, false)],
        }]));
        let r = evaluate(&relay_only);
        let p = r.checks.iter().find(|c| c.name == "path:home").unwrap();
        assert_eq!(p.status, CheckStatus::Warn);
        assert!(p.detail.contains("中继"), "{}", p.detail);
        assert!(p.suggestion.as_deref().unwrap().contains("nexus path home"));
    }

    #[test]
    fn version_check_suggests_upgrade_direction() {
        let mut older_snap = healthy_snapshot();
        let local = status_report("laptop", Some("0.2.0"), true, None, None, true);
        let old_peer = status_report("home", Some("0.1.0"), true, Some(PathKind::Direct), Some(4), true);
        older_snap.cli_version = "0.2.0".into();
        older_snap.daemon = Ok(local.clone());
        older_snap.list = Some(Ok(vec![
            ListEntry { report: local.clone(), is_self: true },
            ListEntry { report: old_peer, is_self: false },
        ]));
        let r = evaluate(&older_snap);
        let v = r.checks.iter().find(|c| c.name == "version").unwrap();
        assert_eq!(v.status, CheckStatus::Warn);
        assert!(v.suggestion.as_deref().unwrap().contains("nexus upgrade --to home"));

        let mut newer_snap = older_snap;
        let new_peer = status_report("home", Some("0.3.0"), true, Some(PathKind::Direct), Some(4), true);
        newer_snap.list = Some(Ok(vec![
            ListEntry { report: local, is_self: true },
            ListEntry { report: new_peer, is_self: false },
        ]));
        let r = evaluate(&newer_snap);
        let v = r.checks.iter().find(|c| c.name == "version").unwrap();
        assert_eq!(v.status, CheckStatus::Warn);
        assert!(v.suggestion.as_deref().unwrap().contains("升级本机"));
    }

    #[test]
    fn name_resolution_handles_tun_degraded_and_bad_route() {
        let mut with_tun = healthy_snapshot();
        with_tun.tun = Some(Ok(Some(TunReport {
            name: "nexus0".into(),
            net: "198.18.0.0/16".into(),
            dns: "198.18.0.2".into(),
        })));
        let r = evaluate(&with_tun);
        let dns = r.checks.iter().find(|c| c.name == "name_resolution").unwrap();
        assert_eq!(dns.status, CheckStatus::Ok);
        assert!(dns.detail.contains("198.18.0.2"));

        let mut degraded = healthy_snapshot();
        degraded.route_explain = Some(Err("unsupported".into()));
        let r = evaluate(&degraded);
        assert_eq!(r.overall, CheckStatus::Warn);
        assert_eq!(exit_code(&r), 0);
        assert_eq!(r.checks.iter().find(|c| c.name == "name_resolution").unwrap().status, CheckStatus::Warn);

        let mut broken = healthy_snapshot();
        broken.route_explain = Some(Ok(RouteExplanation::BadInternalName));
        let r = evaluate(&broken);
        assert_eq!(r.overall, CheckStatus::Fail);
        assert_eq!(exit_code(&r), 1);
        assert_eq!(r.checks.iter().find(|c| c.name == "name_resolution").unwrap().status, CheckStatus::Fail);
    }

    /// R149：本机 TUN 网段与 Clash 的 TUN 路由重叠时警告并给出下一步；未启用 TUN 时只说明来源。
    #[test]
    fn tun_net_overlap_warns_with_next_step() {
        use nexus_wire::NetConflict;
        let clash = vec![NetConflict { source: "route".into(), iface: "Meta".into(), net: "198.18.0.0/15".into() }];
        let tun = Some(TunReport { name: "nexus0".into(), net: "198.18.0.0/16".into(), dns: "198.18.0.2".into() });
        let mut snap = healthy_snapshot();
        snap.local_network = Some(Ok(LocalNetworkReport { tun: tun.clone(), listeners: vec![], notes: vec![], conflicts: clash.clone() }));
        let r = evaluate(&snap);
        let item = r.checks.iter().find(|c| c.name == "tun_net").unwrap();
        assert_eq!(item.status, CheckStatus::Warn);
        assert!(item.detail.contains("Meta 198.18.0.0/15"), "{item:?}");
        assert!(item.suggestion.as_deref().unwrap().contains("--tun-net"), "{item:?}");
        assert_eq!(exit_code(&r), 0);

        snap.local_network = Some(Ok(LocalNetworkReport { tun, listeners: vec![], notes: vec![], conflicts: vec![] }));
        assert_eq!(evaluate(&snap).checks.iter().find(|c| c.name == "tun_net").unwrap().status, CheckStatus::Ok);

        snap.local_network = Some(Ok(LocalNetworkReport { tun: None, listeners: vec![], notes: vec![], conflicts: clash }));
        let item = evaluate(&snap).checks.into_iter().find(|c| c.name == "tun_net").unwrap();
        assert_eq!(item.status, CheckStatus::Ok);
        assert!(item.detail.contains("不是 Nexus 分配的"), "{item:?}");

        snap.local_network = Some(Err("old daemon".into()));
        assert_eq!(evaluate(&snap).checks.iter().find(|c| c.name == "tun_net").unwrap().status, CheckStatus::Warn);
    }

    #[test]
    fn recovery_readiness_warns_until_confirmed() {
        use nexus_wire::{RecoveryCheck, RecoveryReadiness};
        for state in [RecoveryCheck::Skipped, RecoveryCheck::Unconfirmed, RecoveryCheck::Unknown] {
            let mut snap = healthy_snapshot();
            snap.recovery = Some(RecoveryReadiness { state, generated_at: None, checked_at: None });
            let r = evaluate(&snap);
            let c = r.checks.iter().find(|c| c.name == "recovery").expect("管理设备应当有恢复就绪检查");
            assert_eq!(c.status, CheckStatus::Warn, "{state:?}");
            let next = c.suggestion.as_deref().unwrap();
            assert!(next.contains("nexus recovery confirm") && next.contains("nexus rotate-root"), "{next}");
            assert_eq!(exit_code(&r), 0, "警告不改变退出码");
        }
        let mut snap = healthy_snapshot();
        snap.recovery = Some(RecoveryReadiness { state: RecoveryCheck::Confirmed, generated_at: None, checked_at: None });
        let r = evaluate(&snap);
        assert_eq!(r.checks.iter().find(|c| c.name == "recovery").unwrap().status, CheckStatus::Ok);
        assert!(evaluate(&healthy_snapshot()).checks.iter().all(|c| c.name != "recovery"), "成员没有这一项");
    }

    #[test]
    fn recovery_shares_warn_until_enough_placed_and_fresh() {
        use nexus_wire::recovery_shares::{RecoverySharesStatus, ShareDistribution, ShareHolderStatus};
        let dist = |placed: [bool; 3], stale: bool| ShareDistribution {
            set_id: "01020304".into(),
            threshold: 2,
            holders: ["home", "office", "nas"]
                .iter()
                .zip(placed)
                .map(|(n, p)| ShareHolderStatus { name: n.to_string(), placed: p })
                .collect(),
            created_at: nexus_core_proto::Timestamp(1),
            stale,
        };
        let status = |d: Option<ShareDistribution>| RecoverySharesStatus { admin: true, distribution: d, held: None, pending_requests: 0 };
        let check = |st: RecoverySharesStatus| {
            let mut snap = healthy_snapshot();
            snap.recovery_shares = Some(st);
            evaluate(&snap).checks.into_iter().find(|c| c.name == "recovery_shares")
        };
        assert_eq!(check(status(None)).unwrap().status, CheckStatus::Info);
        assert_eq!(check(status(Some(dist([true, true, false], false)))).unwrap().status, CheckStatus::Ok);
        let low = check(status(Some(dist([true, false, false], false)))).unwrap();
        assert_eq!(low.status, CheckStatus::Warn);
        assert!(low.detail.contains("1/3"), "{low:?}");
        let stale = check(status(Some(dist([true, true, true], true)))).unwrap();
        assert_eq!(stale.status, CheckStatus::Warn);
        assert!(stale.suggestion.unwrap().contains("nexus recovery shares create"));
        // 成员（不是管理设备）没有这一项。
        assert!(check(RecoverySharesStatus { admin: false, distribution: None, held: None, pending_requests: 0 }).is_none());
    }

    #[test]
    fn unjoined_node_warns_instead_of_failing() {
        let local = status_report("laptop", Some("0.1.0"), true, None, None, false);
        let snap = DoctorSnapshot {
            cli_version: "0.1.0".into(),
            daemon: Ok(local.clone()),
            list: Some(Ok(vec![ListEntry { report: local, is_self: true }])),
            paths: Some(Ok(vec![])),
            tun: Some(Ok(None)),
            route_explain: Some(Ok(RouteExplanation::Service { device: "laptop".into(), service: "probe".into() })),
            supervisor: None,
            recovery: None,
            recovery_shares: None,
            push: None,
            local_network: Some(Ok(LocalNetworkReport { tun: None, listeners: vec![], notes: vec![], conflicts: vec![] })),
            relays: None,
            public_relay_fallback: None,
            enrollment: None,
            diag: None,
            subscription_hits: None,
            last_exit: None,
        };
        let report = evaluate(&snap);
        assert_eq!(report.overall, CheckStatus::Warn);
        assert_eq!(exit_code(&report), 0);
        assert_eq!(report.checks.iter().find(|c| c.name == "devices").unwrap().status, CheckStatus::Warn);
    }

    // covers: R146
    #[test]
    fn push_failure_warns_and_missing_registration_is_a_hint() {
        use nexus_wire::{PushDelivery, PushStatus, PushTargetInfo};
        let mut snap = healthy_snapshot();
        snap.push = Some(PushStatus {
            enabled: false,
            endpoint_host: None,
            nodes: Vec::new(),
            last_wake: None,
            targets: vec![PushTargetInfo {
                device: "phone".into(),
                endpoint_host: "push.example.org".into(),
                registered_at: Timestamp(1),
                last: Some(PushDelivery { at: Timestamp(2), ok: false, detail: "连不上推送中继 push.example.org".into() }),
            }],
            approvers_without_push: vec!["tablet".into()],
            official_relay_deployed: false,
        });
        let report = evaluate(&snap);
        let phone = report.checks.iter().find(|c| c.name == "push:phone").unwrap();
        assert_eq!(phone.status, CheckStatus::Warn);
        assert!(phone.detail.contains("推送不可用") && phone.detail.contains("超时拒绝"), "{phone:?}");
        assert!(phone.suggestion.as_deref().unwrap().contains("官方推送中继未部署"), "{phone:?}");
        let hint = report.checks.iter().find(|c| c.name == "push").unwrap();
        assert_eq!(hint.status, CheckStatus::Info);
        assert!(hint.detail.contains("tablet"), "{hint:?}");
        assert_eq!(exit_code(&report), 0, "推送不可用不改变退出码");
    }

    #[test]
    fn supervisor_check_is_a_hint_not_a_failure() {
        use crate::autostart::Supervisor;
        let none = Supervisor { manager: "none", definition: None, linger: None, next_steps: vec![] };
        let mut snap = healthy_snapshot();
        snap.supervisor = Some(none);
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "supervisor").unwrap();
        assert_eq!(item.status, CheckStatus::Info);
        assert!(item.suggestion.as_deref().unwrap().contains("nexus daemon install"));
        assert_eq!(report.overall, CheckStatus::Ok, "提示不影响总体结论");
        assert_eq!(exit_code(&report), 0);
        assert!(format_json(&report).contains("\"status\":\"info\""));

        let no_linger = Supervisor {
            manager: "systemd-user",
            definition: Some("/home/u/.config/systemd/user/nexus.service".into()),
            linger: Some(false),
            next_steps: vec!["loginctl enable-linger u".into()],
        };
        snap.supervisor = Some(no_linger);
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "supervisor").unwrap();
        assert_eq!(item.status, CheckStatus::Info);
        assert_eq!(item.suggestion.as_deref(), Some("loginctl enable-linger u"));

        let ok = Supervisor {
            manager: "systemd-system",
            definition: Some("/etc/systemd/system/nexus.service".into()),
            linger: None,
            next_steps: vec![],
        };
        snap.supervisor = Some(ok);
        let report = evaluate(&snap);
        assert_eq!(report.checks.iter().find(|c| c.name == "supervisor").unwrap().status, CheckStatus::Ok);
    }

    fn diag_event(t: u64, kind: &str, fields: serde_json::Value) -> nexus_fabric::diag::Event {
        nexus_fabric::diag::Event { t, src: "core".into(), kind: kind.into(), fields: fields.as_object().cloned().unwrap_or_default() }
    }

    // covers: R174
    #[test]
    fn recent_drops_warn_when_a_peer_flaps_and_ok_when_quiet() {
        let now = 10_000_000;
        let quiet = DiagSnapshot { path: "/d/diag.jsonl".into(), events: vec![diag_event(now - 5, "conn.open", json!({ "peer": "aaaa" }))], now_ms: now };
        assert_eq!(check_recent_drops(&quiet).status, CheckStatus::Ok);
        let flapping = DiagSnapshot {
            path: "/d/diag.jsonl".into(),
            events: vec![
                // 一小时之前的不算。
                diag_event(now - DIAG_WINDOW_MS - 1, "conn.close", json!({ "peer": "old", "reason": "x" })),
                diag_event(now - 20, "conn.close", json!({ "peer": "abcd1234", "reason": "空闲超时（timed out）", "lived_ms": 1500, "by": "network" })),
                diag_event(now - 10, "conn.close", json!({ "peer": "abcd1234", "reason": "本机关闭了连接", "by": "local" })),
            ],
            now_ms: now,
        };
        let item = check_recent_drops(&flapping);
        assert_eq!(item.status, CheckStatus::Warn, "{item:?}");
        assert!(item.detail.contains("abcd1234 断开 1 次，最短只连了 1.5 秒，最后原因：空闲超时"), "{}", item.detail);
        assert!(!item.detail.contains("old"));
        assert!(item.suggestion.as_deref().unwrap().contains("/d/diag.jsonl"));
        assert!(item.suggestion.as_deref().unwrap().contains("诊断日志"));
        let long_lived = DiagSnapshot {
            path: "/d/diag.jsonl".into(),
            events: vec![diag_event(now - 20, "peer.offline", json!({ "peer": "x", "peer_name": "laptop", "reason": "5 秒内没有回应" }))],
            now_ms: now,
        };
        assert_eq!(check_recent_drops(&long_lived).status, CheckStatus::Info);
        let crashed = DiagSnapshot {
            path: "/d/diag.jsonl".into(),
            events: vec![diag_event(now - 20, "panic", json!({ "message": "boom", "location": "a.rs:1" }))],
            now_ms: now,
        };
        let item = check_recent_drops(&crashed);
        assert_eq!(item.status, CheckStatus::Warn);
        assert!(item.detail.contains("崩溃 1 次") && item.detail.contains("boom a.rs:1"), "{}", item.detail);
    }

    // covers: R269
    #[test]
    fn relay_home_warns_when_only_loopback_or_loopback_is_selected() {
        let status = |url: &str, home: bool| nexus_wire::connectivity::RelayStatusInfo {
            id: url.into(),
            url: url.into(),
            region: None,
            scope: nexus_core_proto::connectivity::RelayScope::Wan,
            insecure: url.starts_with("http://"),
            priority: 0,
            source: "anchor".into(),
            served_by: None,
            dialable: true,
            excluded: None,
            home,
            connected: home,
            last_error: None,
            last_probe: None,
        };
        // 只有 loopback 候选 → 警告，明示外部设备无法经此 home 到达本机。
        let mut snap = healthy_snapshot();
        snap.relays = Some(Ok(vec![status("http://localhost:3340", true)]));
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "relay_home").expect("只有 loopback 时应给 relay_home 检查");
        assert_eq!(item.status, CheckStatus::Warn);
        assert!(item.detail.contains("loopback") && item.detail.contains("外部设备无法经此") && item.detail.contains("仅本机开发"), "{item:?}");
        assert!(item.suggestion.as_deref().unwrap().contains("非回环中继"), "{item:?}");
        assert_eq!(exit_code(&report), 0, "警告不改变退出码");

        // 混合候选但 loopback 实际作 home → 同样警告。
        snap.relays = Some(Ok(vec![status("http://localhost:3340", true), status("https://signal.example", false)]));
        let report = evaluate(&snap);
        assert!(report.checks.iter().any(|c| c.name == "relay_home" && c.status == CheckStatus::Warn));

        // 非 loopback 当 home → 不误报；没有候选数据 → 不添加检查；读取失败 → 显式提示而不是静默。
        snap.relays = Some(Ok(vec![status("http://localhost:3340", false), status("https://signal.example", true)]));
        let report = evaluate(&snap);
        assert!(!report.checks.iter().any(|c| c.name == "relay_home"), "非 loopback home 不应告警");
        snap.relays = None;
        let report = evaluate(&snap);
        assert!(!report.checks.iter().any(|c| c.name == "relay_home"));
        snap.relays = Some(Err("unsupported".into()));
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "relay_home").expect("读取失败不应静默");
        assert_eq!(item.status, CheckStatus::Warn);
        assert!(item.detail.contains("无法读取中继候选列表") && item.detail.contains("不能确认"), "{item:?}");
        // R288：中继检查的人类可读文本不含 home/主中继（JSON 检查 ID 保留兼容），全部外部候选失败也告警。
        let relay_text = format!("{:?} {:?}", item.detail, item.suggestion).to_lowercase();
        assert!(!relay_text.contains("home") && !relay_text.contains("主中继"), "{relay_text}");
        let rendered = format_text(&report);
        let relay_line = rendered.lines().find(|l| l.contains("relay_loopback")).expect("显示为 relay_loopback");
        assert!(!relay_line.to_lowercase().contains("home") && !relay_line.contains("主中继"), "{relay_line}");
        snap.relays = Some(Ok(vec![
            {
                let mut s = status("https://relay-a.example", false);
                s.connected = false;
                s.last_error = Some("DNS 解析失败".into());
                s
            },
            {
                let mut s = status("https://relay-b.example", false);
                s.connected = false;
                s.last_error = Some("连接失败".into());
                s
            },
        ]));
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "relay_home").expect("外部候选全部失败应给提示");
        assert!(item.detail.contains("全部中继不可用"), "{item:?}");
        let json = format_json(&report);
        assert!(json.contains("\"relay_home\""), "JSON 保留检查 ID 兼容：{json}");
        let relay_text = format!("{:?} {:?}", item.detail, item.suggestion).to_lowercase();
        assert!(!relay_text.contains("home") && !relay_text.contains("主中继"), "{relay_text}");
    }

    fn enrollment_report(
        status: nexus_core_proto::enrollment::EnrollmentStatus,
        joined: bool,
        roster_version: Option<u64>,
        reason: Option<String>,
    ) -> nexus_wire::EnrollmentRequestReport {
        use nexus_core_proto::enrollment::{EnrollmentRecord, RequestId};
        let now = crate::last_exit::now_ms();
        nexus_wire::EnrollmentRequestReport {
            record: EnrollmentRecord {
                request_id: RequestId([7u8; 16]),
                network_id: nexus_core_proto::PublicKey([1u8; 32]),
                device_id: NodeId([2u8; 32]),
                fingerprint: "AA:BB:CC:DD".into(),
                device_name: "laptop".into(),
                platform: "linux".into(),
                addr_hint: String::new(),
                provider_url: "http://127.0.0.1:8080".into(),
                challenge_sas: "7KQ4-9XZ2".into(),
                created_at: Timestamp(now - 1_000),
                expires_at: Timestamp(now + 3_600_000),
                status,
                decided_at: None,
                decided_by: None,
                reason,
                grant_id: None,
            },
            joined,
            roster_version,
            note: None,
        }
    }

    // covers: R277
    #[test]
    fn pending_enrollment_renders_diagnosis_item_and_json_stage() {
        let mut snap = healthy_snapshot();
        snap.enrollment = Some(EnrollmentSnapshot::Record(Box::new(enrollment_report(
            nexus_core_proto::enrollment::EnrollmentStatus::Pending,
            false,
            None,
            None,
        ))));
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "enrollment").expect("应有入网诊断项");
        assert_eq!(item.status, CheckStatus::Info);
        assert!(item.suggestion.is_some());
        assert_eq!(report.enrollment.as_ref().unwrap().stage, EnrollmentStage::PendingApproval);
        let json: Value = serde_json::from_str(&format_json(&report)).unwrap();
        assert_eq!(json["enrollment"]["stage"], "pending_approval");
        assert!(json["enrollment"]["suggestion"].as_str().unwrap().contains("nexus enroll approve"));
        assert_eq!(exit_code(&report), 0);
        // A direct-only node can have no relay candidate. Other doctor checks remain independent.
        snap.relays = Some(Ok(Vec::new()));
        let report = evaluate(&snap);
        assert_eq!(report.enrollment.as_ref().unwrap().stage, EnrollmentStage::PendingApproval);
        assert_eq!(report.checks.iter().find(|c| c.name == "enrollment").unwrap().status, CheckStatus::Info);
    }

    // covers: R277
    #[test]
    fn rejected_enrollment_fails_doctor_with_unique_stage() {
        let mut snap = healthy_snapshot();
        snap.enrollment = Some(EnrollmentSnapshot::Record(Box::new(enrollment_report(
            nexus_core_proto::enrollment::EnrollmentStatus::Rejected,
            false,
            None,
            Some("未核对指纹".into()),
        ))));
        let report = evaluate(&snap);
        let item = report.checks.iter().find(|c| c.name == "enrollment").unwrap();
        assert_eq!(item.status, CheckStatus::Fail);
        assert_eq!(report.enrollment.as_ref().unwrap().stage, EnrollmentStage::Rejected);
        assert!(item.detail.contains("未核对指纹"));
        assert_eq!(exit_code(&report), 1);
    }

    // covers: R277
    #[test]
    fn enrollment_unavailable_is_info_not_failure() {
        let mut snap = healthy_snapshot();
        for error in ["旧 daemon 不认识这个请求", "permission denied", "TLS handshake failed"] {
            snap.enrollment = Some(EnrollmentSnapshot::Error(error.into()));
            let report = evaluate(&snap);
            let item = report.checks.iter().find(|c| c.name == "enrollment").unwrap();
            assert_eq!(item.status, CheckStatus::Info);
            assert_eq!(report.enrollment.as_ref().unwrap().stage, EnrollmentStage::Unavailable);
            assert_eq!(exit_code(&report), 0);
        }
    }

    // covers: R291 F291-1, F291-2, F291-3
    #[test]
    fn relay_public_fallback_check_reports_switch_takeover_and_disabled_without_home() {
        let status = |enabled: bool, own_all_failed: bool, took_over: bool, all_unavailable: bool| {
            let notice = nexus_core_proto::connectivity::relay_fallback_notice(
                enabled,
                true,
                4,
                "cli",
                own_all_failed,
                took_over,
                all_unavailable,
            );
            PublicRelayFallbackStatus {
                enabled,
                public_urls: 4,
                configured_public_urls: vec!["http://127.0.0.1:4001".into()],
                active_public_urls: if enabled && took_over { vec!["http://127.0.0.1:4001".into()] } else { vec![] },
                own_candidates: 1,
                own_all_failed,
                public_took_over: took_over,
                all_unavailable,
                notice,
            }
        };
        let on = check_relay_public_fallback(&status(true, true, true, false));
        assert_eq!(on.name, "relay_public_fallback");
        assert_eq!(on.status, CheckStatus::Warn);
        assert!(on.detail.contains("公共中继") && on.detail.contains("自建中继全部不可用，公共后备接管"), "{}", on.detail);
        let all_down = check_relay_public_fallback(&status(true, true, false, true));
        assert!(all_down.detail.contains("全部中继不可用"), "{}", all_down.detail);
        let off = check_relay_public_fallback(&status(false, false, false, false));
        assert!(off.detail.contains("公共后备中继已关闭") && off.detail.contains("开关=off"), "{}", off.detail);
        for c in [on, all_down, off] {
            let text = format!("{:?} {:?}", c.detail, c.suggestion).to_lowercase();
            assert!(!text.contains("home") && !text.contains("主中继"), "{text}");
        }
        // 统一文案四种状态与 Android/CLI 关闭方式。
        let only_public = nexus_core_proto::connectivity::relay_fallback_notice(true, false, 4, "cli", false, false, false);
        assert!(only_public.contains("当前只使用公共中继") && only_public.contains("--public-relay-fallback off"));
        let off_no_own = nexus_core_proto::connectivity::relay_fallback_notice(false, false, 4, "cli", false, false, false);
        assert!(off_no_own.contains("公共后备中继已关闭，且没有自建中继：中继已禁用"));
        let android = nexus_core_proto::connectivity::relay_fallback_notice(true, true, 4, "android", false, false, false);
        assert!(android.contains("公共中继后备") && !android.contains("--public-relay-fallback"));
    }


    // covers: R294 F294-2
    #[test]
    fn r294_doctor_reports_degraded_peer_as_slow_online() {
        let mut snap = healthy_snapshot();
        if let Some(Ok(entries)) = snap.list.as_mut() {
            let peer = entries.iter_mut().find(|e| !e.is_self).unwrap();
            peer.report.degraded = true;
            peer.report.rtt_ms = Some(6_000);
        }
        let report = evaluate(&snap);
        let device = report.checks.iter().find(|c| c.name == "device:home").expect("device:home check");
        assert_eq!(device.status, CheckStatus::Warn, "{device:?}");
        assert!(device.detail.contains("在线但慢"), "{device:?}");
        assert!(!device.detail.contains("离线"), "{device:?}");
    }

}
