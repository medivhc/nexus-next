//! 连通性韧性的命令（R126–R135）：中继与碰头服务候选池、Peer Transit、LAN Gateway 和连通性诊断。
//! 设计见 docs/design-relay-mesh.md。

use crate::{call, fail, fail_wire, parse_ttl, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_core_proto::connectivity::{RelayScope, TransitLimits};
use nexus_wire::connectivity::{
    ConnectivityCtl, ConnectivityCtlResponse, ConnectivityDiagnostics, ConnectivityEvent, MemberRelayAdmission,
    ProbeReport, RelayAddSpec, RelayStatusInfo, RendezvousAddSpec, TransitServersSpec,
};
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};

#[derive(Debug, Subcommand)]
pub enum RelayCmd {
    /// 探测并把中继加入网络的候选池（只能在管理设备上执行）。探测失败的中继不会入池
    Add {
        /// 中继地址，例如 https://relay.example.com
        url: String,
        /// 候选标识，默认取主机名
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        region: Option<String>,
        /// 只在这个局域网段内可达（LAN Gateway 的中继），例如 192.168.1.0/24。不会作为公网地址分发
        #[arg(long, value_name = "网段")]
        lan: Option<String>,
        /// 允许 http 或不校验证书的中继（只用于测试和内网，流量仍由 QUIC 端到端加密）
        #[arg(long)]
        insecure: bool,
        /// 优先级，越小越优先
        #[arg(long, default_value_t = 100)]
        priority: u8,
        /// 由哪台设备提供（`daemon --serve-relay` 的成员中继）
        #[arg(long, value_name = "设备")]
        served_by: Option<String>,
    },
    /// 列出中继候选和它们的状态：已配置、已探测、可拨号、当前活跃、最近失败
    Ls,
    /// 把中继移出候选池（只能在管理设备上执行）
    Rm { id: String },
    /// 探测一个中继候选（标识）或任意中继地址：TCP、TLS 握手、中继分配、真实转发
    Probe { target: String },
}

#[derive(Debug, Subcommand)]
pub enum RendezvousCmd {
    /// 探测并把碰头服务加入网络的候选池（只能在管理设备上执行）
    Add {
        url: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[arg(long, default_value_t = 100)]
        priority: u8,
    },
    Ls,
    Rm { id: String },
    /// 探测一个碰头服务：发布一条临时记录再查回来
    Probe { target: String },
}

#[derive(Debug, Subcommand)]
pub enum TransitCmd {
    /// 本机转接服务的状态、管理授权和当前转接
    Status,
    /// 本机打开转接服务（还需要管理策略授权本机承担转接）
    Enable {
        /// 同时转接的最大数量，0 表示不限
        #[arg(long, default_value_t = 8)]
        max_connections: u32,
        /// 带宽上限，例如 10MB/s、50Mbit；0 表示不限
        #[arg(long, default_value = "0")]
        max_bandwidth: String,
        /// 每次转接的流量上限，例如 1GB；0 表示不限
        #[arg(long, default_value = "0")]
        max_bytes: String,
        /// 每次转接的最长时长，例如 30m、2h；省略表示不限
        #[arg(long)]
        max_duration: Option<String>,
    },
    /// 本机关闭转接服务，立即拒绝新的转接
    Disable,
    /// 修改网络的转接策略（只能在管理设备上执行）
    Policy {
        /// 成员能否发起转接
        #[arg(long, value_parser = ["allow", "deny"])]
        requests: Option<String>,
        /// 谁可以承担转接：disabled、any，或逗号分隔的设备名
        #[arg(long)]
        servers: Option<String>,
        /// 撤销这台设备的转接服务权限（可重复）
        #[arg(long)]
        deny: Vec<String>,
        /// 恢复这台设备的转接服务权限（可重复）
        #[arg(long)]
        undeny: Vec<String>,
    },
    /// 经另一台设备转接到目标设备；省略 --via 时按可达性通告自动选共同邻居
    Connect {
        target: String,
        #[arg(long)]
        via: Option<String>,
    },
    /// 全网可达性矩阵（只有管理设备可以读）
    Reachability,
}

pub(crate) enum Op<'a> {
    Relay(&'a RelayCmd),
    Rendezvous(&'a RendezvousCmd),
    Transit(&'a TransitCmd),
    Gateway(Option<bool>),
    Doctor { node: Option<String>, events: Option<u32> },
    JoinVia(String),
}

/// 带宽、流量：数字加可选单位（B、KB、MB、GB，或 Kbit、Mbit、Gbit），可以带 /s。
pub fn parse_amount(text: &str) -> Option<u64> {
    let t = text.trim().trim_end_matches("/s").trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: u64 = num.parse().ok()?;
    let mul = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "kbit" | "kbps" => 1_000 / 8,
        "mbit" | "mbps" => 1_000_000 / 8,
        "gbit" | "gbps" => 1_000_000_000 / 8,
        _ => return None,
    };
    n.checked_mul(mul)
}

fn request(op: &Op<'_>) -> Result<ConnectivityCtl, String> {
    Ok(match op {
        Op::Relay(RelayCmd::Add { url, id, region, lan, insecure, priority, served_by }) => ConnectivityCtl::RelayAdd(RelayAddSpec {
            url: url.clone(),
            id: id.clone(),
            region: region.clone(),
            scope: if lan.is_some() { RelayScope::Lan } else { RelayScope::Wan },
            lan_prefix: lan.clone(),
            insecure: *insecure,
            priority: *priority,
            served_by: served_by.clone(),
        }),
        Op::Relay(RelayCmd::Ls) => ConnectivityCtl::RelayList,
        Op::Relay(RelayCmd::Rm { id }) => ConnectivityCtl::RelayRm { id: id.clone() },
        Op::Relay(RelayCmd::Probe { target }) => ConnectivityCtl::RelayProbe { target: target.clone() },
        Op::Rendezvous(RendezvousCmd::Add { url, id, region, insecure, priority }) => {
            ConnectivityCtl::RendezvousAdd(RendezvousAddSpec {
                url: url.clone(),
                id: id.clone(),
                region: region.clone(),
                insecure: *insecure,
                priority: *priority,
            })
        }
        Op::Rendezvous(RendezvousCmd::Ls) => ConnectivityCtl::RendezvousList,
        Op::Rendezvous(RendezvousCmd::Rm { id }) => ConnectivityCtl::RendezvousRm { id: id.clone() },
        Op::Rendezvous(RendezvousCmd::Probe { target }) => ConnectivityCtl::RendezvousProbe { target: target.clone() },
        Op::Transit(TransitCmd::Status) => ConnectivityCtl::TransitStatus,
        Op::Transit(TransitCmd::Enable { max_connections, max_bandwidth, max_bytes, max_duration }) => {
            let max_bandwidth = parse_amount(max_bandwidth).ok_or_else(|| format!("--max-bandwidth 的格式不对：{max_bandwidth}（例如 10MB/s、50Mbit）"))?;
            let max_bytes = parse_amount(max_bytes).ok_or_else(|| format!("--max-bytes 的格式不对：{max_bytes}（例如 1GB）"))?;
            let max_duration_ms = match max_duration {
                None => 0,
                Some(d) => parse_ttl(d).ok_or_else(|| format!("--max-duration 的格式不对：{d}（例如 30m、2h）"))?,
            };
            ConnectivityCtl::TransitEnable { limits: TransitLimits { max_connections: *max_connections, max_bandwidth, max_bytes, max_duration_ms } }
        }
        Op::Transit(TransitCmd::Disable) => ConnectivityCtl::TransitDisable,
        Op::Transit(TransitCmd::Policy { requests, servers, deny, undeny }) => {
            let servers = servers.as_deref().map(|s| match s {
                "disabled" => TransitServersSpec::Disabled,
                "any" => TransitServersSpec::AnyMember,
                list => TransitServersSpec::Listed(list.split(',').map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect()),
            });
            if requests.is_none() && servers.is_none() && deny.is_empty() && undeny.is_empty() {
                return Err("至少给出 --requests、--servers、--deny、--undeny 之一".into());
            }
            ConnectivityCtl::TransitPolicy {
                requests_allowed: requests.as_deref().map(|r| r == "allow"),
                servers,
                deny: deny.clone(),
                undeny: undeny.clone(),
            }
        }
        Op::Transit(TransitCmd::Connect { target, via }) => ConnectivityCtl::TransitConnect { target: target.clone(), via: via.clone() },
        Op::Transit(TransitCmd::Reachability) => ConnectivityCtl::Reachability,
        Op::Gateway(None) => ConnectivityCtl::GatewayTicket,
        Op::Gateway(Some(on)) => ConnectivityCtl::GatewaySet { on: *on },
        Op::Doctor { events: Some(limit), .. } => ConnectivityCtl::Events { limit: *limit },
        Op::Doctor { node, events: None } => ConnectivityCtl::Doctor { node: node.clone() },
        Op::JoinVia(via) => ConnectivityCtl::JoinVia { via: via.clone() },
    })
}

pub(crate) async fn run<C: Ctl, K: Sink>(op: Op<'_>, json_out: bool, ctl: &C, sink: &mut K) -> i32 {
    let mut req = match request(&op) {
        Ok(r) => r,
        Err(msg) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &msg),
    };
    if let ConnectivityCtl::JoinVia { via } = &mut req {
        if via == "lan" || via == "auto" {
            match crate::gateway_beacon::listen(std::time::Duration::from_secs(6)).await {
                Ok(Some(ticket)) => *via = ticket,
                Ok(None) => return fail(sink, crate::EXIT_NOT_FOUND, "not_found", "局域网里没有发现 LAN Gateway（daemon --gateway）；可以直接给出网关票据"),
                Err(e) => return fail(sink, crate::EXIT_INTERNAL, "internal", &format!("无法监听局域网网关广播：{e}")),
            }
        }
    }
    if let ConnectivityCtl::RelayAdd(spec) = &req {
        if spec.insecure && !json_out {
            sink.err("注意：--insecure 允许 http 或不校验证书的中继，只适合测试和内网；Nexus 的业务流量仍然端到端加密。\n".as_bytes());
        }
    }
    let response = match call(ctl, CtlRequest::Connectivity(req)).await {
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(r) => r,
        Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &e.to_string()),
    };
    let r = match response {
        CtlResponse::Connectivity(r) => r,
        // join --via 的回应和 nexus join 一样。
        CtlResponse::JoinCode { code, short_code, short_code_error, expires_at } => {
            let out = if json_out {
                json!({
                    "schema": JSON_SCHEMA, "code": code, "short_code": short_code, "short_code_error": short_code_error,
                    "expires_at_ms": expires_at.0, "via_gateway": true,
                })
                .to_string()
                    + "\n"
            } else {
                match (short_code, short_code_error) {
                    (Some(short), _) => format!(
                        "加入请求已交给网关。加入码（10 分钟内有效）：\n\n    {short}\n\n在管理设备上运行：nexus device approve {short}\n\n\
                         管理设备连不上碰头服务时，改用长加入码：\n{code}\n"
                    ),
                    (None, why) => format!(
                        "加入请求已交给网关。加入码（10 分钟内有效）：\n\n{code}\n\n在管理设备上运行：nexus device approve <加入码>\n\n\
                         只能用长加入码：{}\n",
                        why.unwrap_or_default()
                    ),
                }
            };
            sink.out(out.as_bytes());
            return 0;
        }
        other => return fail(sink, crate::EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
    };
    // relay ls 顺带读本机成员中继准入统计（R266，F6③）；老常驻程序不认识时忽略。
    let member_relay = if matches!(&r, ConnectivityCtlResponse::Relays(_)) {
        match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::MemberRelayStatus)).await {
            Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::MemberRelay(a))) => Some(a),
            _ => None,
        }
    } else {
        None
    };
    // R291：relay ls 同时读公共后备开关/告知文案；老常驻程序不支持时从候选列表近似推导。
    let fallback_status = if matches!(&r, ConnectivityCtlResponse::Relays(_)) {
        match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::PublicRelayFallbackStatus)).await {
            Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::PublicRelayFallback(st))) => Some(st),
            _ => None,
        }
    } else {
        None
    };
    let failed_probe = matches!(&r, ConnectivityCtlResponse::Probe(p) if !p.ok);
    let loopback_notice = match &r {
        ConnectivityCtlResponse::Relays(list) => loopback_home_notice(list),
        _ => None,
    };
    if json_out {
        let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.insert("schema".into(), json!(JSON_SCHEMA));
        } else {
            v = json!({ "schema": JSON_SCHEMA, "result": v });
        }
        if let Some(a) = &member_relay {
            attach_member_relay(&mut v, a);
        }
        if matches!(&r, ConnectivityCtlResponse::Relays(_)) {
            attach_loopback_notice(&mut v, &loopback_notice);
            let enabled = fallback_status
                .as_ref()
                .map(|st| st.enabled)
                .unwrap_or(true);
            if let Value::Object(map) = &mut v {
                map.insert("public_relay_fallback".into(), json!(if enabled { "on" } else { "off" }));
                if let Some(st) = &fallback_status {
                    map.insert("public_relay_fallback_notice".into(), json!(st.notice));
                    map.insert("public_relay_fallback_urls".into(), json!(st.public_urls));
                }
            }
        }
        sink.out(format!("{v}\n").as_bytes());
    } else {
        let mut text = human(&r);
        if let Some(line) = member_relay.as_ref().and_then(relay_admission_line) {
            text.push_str(&line);
        }
        if let ConnectivityCtlResponse::Relays(list) = &r {
            if let Some(st) = &fallback_status {
                text.push_str(&format!(
                    "公共中继后备：{}（{} 个公共 URL，已连接 {} 个）\n{}\n",
                    if st.enabled { "on" } else { "off" },
                    st.public_urls,
                    st.active_public_urls.len(),
                    st.notice
                ));
            } else {
                let (enabled, notice) = fallback_notice_from_relays(list);
                text.push_str(&format!("公共中继后备：{}\n{}\n", if enabled { "on" } else { "off" }, notice));
            }
        }
        sink.out(text.as_bytes());
    }
    if failed_probe {
        crate::EXIT_UNREACHABLE
    } else {
        0
    }
}

fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".into())
}

fn probe_text(p: &ProbeReport) -> String {
    let mut out = format!("{} {}（{}）：{}\n", p.kind, p.target, p.url, if p.ok { "通过" } else { "失败" });
    for s in &p.steps {
        let ms = s.elapsed_ms.map(|m| format!(" {m}ms")).unwrap_or_default();
        out.push_str(&format!("  [{}] {}{ms} {}\n", if s.ok { "OK" } else { "FAIL" }, s.name, s.detail));
    }
    if let Some(rtt) = p.rtt_ms {
        out.push_str(&format!("  真实转发往返：{rtt}ms\n"));
    }
    out
}

fn events_text(events: &[ConnectivityEvent]) -> String {
    let mut out = String::new();
    for e in events {
        out.push_str(&format!(
            "{} {} {} node={} path={} candidate={}{}\n",
            e.at.0,
            e.kind,
            e.result,
            opt(&e.node),
            opt(&e.path),
            opt(&e.candidate),
            e.detail.as_ref().map(|d| format!(" {d}")).unwrap_or_default()
        ));
    }
    if events.is_empty() {
        out.push_str("没有连通性事件\n");
    }
    out
}

fn diagnostics_text(d: &ConnectivityDiagnostics) -> String {
    let mut out = format!("连通性诊断：{}（连接配置版本 {}）\n", d.node, opt(&d.config_revision));
    out.push_str(&format!("网络接口：{}\n", if d.interfaces.is_empty() { "-".into() } else { d.interfaces.join(", ") }));
    let connected = d.relays.iter().filter(|r| r.connected).count();
    out.push_str(&format!("中继池：共 {} 个候选，已连接 {} 个\n", d.relays.len(), connected));
    for r in &d.relays {
        let state = if !r.dialable {
            format!("未连接（{}）", r.excluded.clone().unwrap_or_else(|| "不可拨号".into()))
        } else if r.connected {
            "已连接".to_string()
        } else if let Some(e) = &r.last_error {
            format!("暂不可用（{e}）")
        } else {
            "连接中".to_string()
        };
        out.push_str(&format!("  {} {} 来源={} 优先级={} 状态={}{}\n", r.id, r.url, r.source, r.priority, state, r.last_error.as_ref().map(|e| format!(" 最近错误：{e}")).unwrap_or_default()));
        if let Some(p) = &r.last_probe {
            for s in &p.steps {
                out.push_str(&format!(
                    "    探测[{}] {} {}ms {}\n",
                    if s.ok { "OK" } else { "FAIL" },
                    s.name,
                    s.elapsed_ms.map(|m| m.to_string()).unwrap_or_else(|| "-".into()),
                    s.detail
                ));
            }
        }
    }
    let (fallback_on, notice) = fallback_notice_from_relays(&d.relays);
    out.push_str(&format!("公共中继后备：{}\n{}\n", if fallback_on { "on" } else { "off" }, notice));
    out.push_str("碰头服务：\n");
    for r in &d.rendezvous {
        out.push_str(&format!("  {} {}{}\n", r.id, r.url, r.last_error.as_ref().map(|e| format!(" 最近失败：{e}")).unwrap_or_default()));
    }
    out.push_str(&format!(
        "转接：本机{}，管理授权{}，活跃 {}，拒绝 {}\n",
        if d.transit.local_enabled { "已打开" } else { "未打开" },
        if d.transit.admin_authorized { "有" } else { "无" },
        d.transit.active.len(),
        d.transit.denied
    ));
    out.push_str("设备：\n");
    for p in &d.peers {
        out.push_str(&format!(
            "  {} {} 路径={} RTT={} 判断={}：{}\n",
            p.name,
            if p.online { "在线" } else { "离线" },
            opt(&p.active_path),
            opt(&p.rtt_ms),
            p.verdict,
            p.evidence
        ));
    }
    if !d.events.is_empty() {
        out.push_str("最近事件：\n");
        out.push_str(&events_text(&d.events));
    }
    out
}

/// R291：当常驻程序不支持状态查询或远端诊断时，从候选列表推导公共后备文案。
pub(crate) fn fallback_notice_from_relays(relays: &[RelayStatusInfo]) -> (bool, String) {
    let public: Vec<&RelayStatusInfo> = relays.iter().filter(|r| r.source == "public").collect();
    let own: Vec<&RelayStatusInfo> = relays.iter().filter(|r| r.source != "public" && r.dialable).collect();
    let enabled = !public.is_empty();
    let own_all_failed = !own.is_empty() && own.iter().all(|r| !r.connected && r.last_error.is_some());
    let public_active = public.iter().any(|r| r.connected);
    let all_unavailable = !relays.is_empty()
        && relays
            .iter()
            .filter(|r| r.dialable)
            .all(|r| !r.connected && r.last_error.is_some());
    let notice = nexus_core_proto::connectivity::relay_fallback_notice(
        enabled,
        !own.is_empty(),
        public.len(),
        "cli",
        own_all_failed,
        own_all_failed && public_active,
        all_unavailable,
    );
    (enabled, notice)
}

/// 中继回环/全部失败提示（R269/R288）：只有 loopback 中继候选、内部首选标记落在
/// loopback 上，或全部外部可达候选都有失败记录时，明示外部设备无法经回环地址到达本机，
/// 或所有中继不可用。人类可读文案不使用 home/主中继措辞；JSON 键 `loopback_home_notice`
/// 仅作旧脚本兼容保留。判定统一复用 `nexus_fabric::relay_url_is_loopback`。
pub(crate) fn loopback_home_notice(relays: &[RelayStatusInfo]) -> Option<String> {
    if relays.is_empty() {
        return None;
    }
    const REASON: &str = "外部设备无法经此回环地址到达本机，仅本机开发/测试可用";
    if relays.iter().all(|r| nexus_fabric::relay_url_is_loopback(&r.url)) {
        let urls = relays.iter().map(|r| r.url.as_str()).collect::<Vec<_>>().join(", ");
        return Some(format!("中继池仅含本机回环地址（loopback）：{urls}；{REASON}；请配置可被其他设备访问的非回环中继"));
    }
    if let Some(r) = relays.iter().find(|r| r.home && nexus_fabric::relay_url_is_loopback(&r.url)) {
        return Some(format!("当前选中的中继是本机回环地址（loopback）：{}；{REASON}；请配置或恢复可被其他设备访问的非回环中继", r.url));
    }
    let dialable: Vec<&RelayStatusInfo> = relays.iter().filter(|r| r.dialable).collect();
    if !dialable.is_empty()
        && dialable.iter().all(|r| !r.connected && r.last_error.as_deref().is_some_and(|e| !e.contains("超出每端点")))
    {
        let failed = dialable
            .iter()
            .map(|r| format!("{}（{}）", r.url, r.last_error.as_deref().unwrap_or("失败")))
            .collect::<Vec<_>>()
            .join("；");
        return Some(format!("全部中继不可用：{failed}；请检查网络、代理或中继配置"));
    }
    None
}

fn attach_loopback_notice(value: &mut Value, notice: &Option<String>) {
    if let (Value::Object(map), Some(notice)) = (value, notice) {
        map.insert("loopback_home_notice".into(), json!(notice));
    }
}

fn relay_admission_line(a: &MemberRelayAdmission) -> Option<String> {
    if !a.serving && a.denied == 0 {
        return None;
    }
    let mut line = if a.serving {
        format!("本机成员中继：运行中，已拒绝 {} 次", a.denied)
    } else {
        format!("本机成员中继：已拒绝 {} 次", a.denied)
    };
    if let Some(last) = &a.last_denied {
        line.push_str(&format!("，最近拒绝：{last}"));
    }
    line.push('\n');
    Some(line)
}

fn attach_member_relay(value: &mut Value, admission: &MemberRelayAdmission) {
    if let Value::Object(map) = value {
        map.insert("member_relay".into(), json!(admission));
    }
}

fn human(r: &ConnectivityCtlResponse) -> String {
    match r {
        ConnectivityCtlResponse::Relays(list) => {
            let mut out = String::new();
            let connected = list.iter().filter(|r| r.connected).count();
            out.push_str(&format!("中继池：共 {} 个候选，已连接 {} 个\n", list.len(), connected));
            for r in list {
                let state = if !r.dialable {
                    format!("未连接（{}）", r.excluded.clone().unwrap_or_else(|| "不可拨号".into()))
                } else if r.connected {
                    "已连接".to_string()
                } else if let Some(e) = &r.last_error {
                    if e.contains("超出每端点") {
                        format!("未连接（{e}）")
                    } else {
                        format!("暂不可用（{e}）")
                    }
                } else {
                    "连接中".to_string()
                };
                let latency = r
                    .last_probe
                    .as_ref()
                    .and_then(|p| p.rtt_ms)
                    .map(|ms| format!(" 最近延迟：{ms}ms"))
                    .unwrap_or_default();
                let mut error = r
                    .last_error
                    .as_ref()
                    .map(|e| format!(" 最近错误：{e}"))
                    .unwrap_or_default();
                if error.is_empty() {
                    if let Some(p) = &r.last_probe {
                        if !p.ok {
                            error = format!(" 最近探测失败：{}", p.steps.iter().find(|s| !s.ok).map(|s| s.detail.as_str()).unwrap_or("失败"));
                        }
                    }
                }
                let probe = r
                    .last_probe
                    .as_ref()
                    .map(|p| format!(" 上次探测：{}", if p.ok { "通过" } else { "失败" }))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {} {} {:?} 优先级={} 来源={} 状态={}{}{}{}\n",
                    r.id, r.url, r.scope, r.priority, r.source, state, latency, error, probe,
                ));
            }
            if list.is_empty() {
                out.push_str("没有中继候选\n");
            }
            if let Some(notice) = loopback_home_notice(list) {
                out.push_str(&format!("注意：{notice}\n"));
            }
            out
        }
        ConnectivityCtlResponse::Rendezvous(list) => {
            let mut out = String::new();
            for r in list {
                out.push_str(&format!(
                    "{} {} 优先级={} 来源={}{}\n",
                    r.id,
                    r.url,
                    r.priority,
                    r.source,
                    r.last_error.as_ref().map(|e| format!(" 最近失败：{e}")).unwrap_or_default()
                ));
            }
            if list.is_empty() {
                out.push_str("没有碰头服务\n");
            }
            out
        }
        ConnectivityCtlResponse::Probe(p) => probe_text(p),
        ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe } => {
            let mut out = probe.as_ref().map(probe_text).unwrap_or_default();
            out.push_str(&format!("连接配置已更新到版本 {revision}，已下发 {pushed} 台设备"));
            if !unreachable.is_empty() {
                out.push_str(&format!("；暂时连不上：{}（它们上线后会同步）", unreachable.join(", ")));
            }
            out.push('\n');
            out
        }
        ConnectivityCtlResponse::Transit(t) => {
            let mut out = format!(
                "本机转接服务：{}\n管理策略授权本机承担转接：{}\n网络允许成员发起转接：{}\n",
                if t.local_enabled { "已打开" } else { "未打开" },
                if t.admin_authorized { "是" } else { "否" },
                if t.requests_allowed { "是" } else { "否" },
            );
            out.push_str(&format!(
                "上限：连接 {}，带宽 {} B/s，流量 {} B，时长 {} ms（0 表示不限）\n",
                t.limits.max_connections, t.limits.max_bandwidth, t.limits.max_bytes, t.limits.max_duration_ms
            ));
            for s in &t.active {
                out.push_str(&format!("  {} → {} 已转发 {} 字节\n", s.requester, s.target, s.bytes));
            }
            out.push_str(&format!("已拒绝 {} 次{}；排队 {}\n", t.denied, t.last_denial.as_ref().map(|d| format!("，最近：{d}")).unwrap_or_default(), t.queued));
            out
        }
        ConnectivityCtlResponse::TransitConnected { target, via, path } => format!("已经经 {via} 转接到 {target}（路径 {path}）\n"),
        ConnectivityCtlResponse::Doctor(d) => diagnostics_text(d),
        ConnectivityCtlResponse::Events(e) => events_text(e),
        ConnectivityCtlResponse::Reachability(rows) => {
            let mut out = String::new();
            for r in rows {
                out.push_str(&format!(
                    "{} → {} 路径={} RTT={} 可转接={}\n",
                    r.publisher,
                    r.target,
                    r.path,
                    opt(&r.rtt_ms),
                    if r.transit_available { "是" } else { "否" }
                ));
            }
            if rows.is_empty() {
                out.push_str("没有有效的可达性通告\n");
            }
            out
        }
        ConnectivityCtlResponse::MemberRelay(a) => {
            relay_admission_line(a).unwrap_or_else(|| "本机没有提供成员中继\n".into())
        }
        ConnectivityCtlResponse::PublicRelayFallback(st) => format!(
            "公共中继后备：{}（{} 个公共 URL，已连接 {} 个，自有候选 {} 个）\n{}\n",
            if st.enabled { "on" } else { "off" },
            st.public_urls,
            st.active_public_urls.len(),
            st.own_candidates,
            st.notice
        ),
        ConnectivityCtlResponse::GatewayTicket { ticket, enabled, name } => {
            if *enabled {
                format!("{name} 是 LAN Gateway。新设备在局域网里运行：\n\n    nexus join --via lan\n\n或者直接给出网关票据：\n\n    nexus join --via {ticket}\n")
            } else {
                format!("{name} 没有打开 LAN Gateway（用 nexus daemon --gateway 启动）。网关票据：\n{ticket}\n")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // covers: R132
    use super::*;

    #[test]
    fn amounts_accept_bytes_and_bits() {
        assert_eq!(parse_amount("0"), Some(0));
        assert_eq!(parse_amount("10MB/s"), Some(10_000_000));
        assert_eq!(parse_amount("50Mbit"), Some(6_250_000));
        assert_eq!(parse_amount("1GB"), Some(1_000_000_000));
        assert_eq!(parse_amount("1 parsec"), None);
    }
}

#[cfg(test)]
mod relay_admission_tests {
    // covers: R266
    use super::*;

    #[test]
    fn relay_ls_shows_member_relay_admission_denials() {
        let none = MemberRelayAdmission::default();
        assert_eq!(relay_admission_line(&none), None);
        let running = MemberRelayAdmission { serving: true, denied: 0, last_denied: None };
        let line = relay_admission_line(&running).unwrap();
        assert!(line.contains("运行中") && line.contains("0 次"), "{line}");
        let denied = MemberRelayAdmission {
            serving: true,
            denied: 2,
            last_denied: Some("abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发".into()),
        };
        let line = relay_admission_line(&denied).unwrap();
        assert!(line.contains("已拒绝 2 次") && line.contains("最近拒绝：abcd1234：不是本网络名册里的设备"), "{line}");
        let mut value = json!({ "Relays": [] });
        attach_member_relay(&mut value, &denied);
        assert_eq!(value["member_relay"]["serving"], true);
        assert_eq!(value["member_relay"]["denied"], 2);
        assert!(value["member_relay"]["last_denied"].as_str().unwrap().contains("不是本网络名册里的设备"));
    }
}

#[cfg(test)]
mod loopback_home_tests {
    // covers: R269
    use super::*;

    fn relay(url: &str, home: bool) -> RelayStatusInfo {
        RelayStatusInfo {
            id: url.into(),
            url: url.into(),
            region: None,
            scope: RelayScope::Wan,
            insecure: url.starts_with("http://"),
            priority: 0,
            source: "cli".into(),
            served_by: None,
            dialable: true,
            excluded: None,
            home,
            connected: home,
            last_error: None,
            last_probe: None,
        }
    }

    #[test]
    fn relay_ls_notes_loopback_only_candidates_and_loopback_home() {
        assert_eq!(loopback_home_notice(&[]), None);
        assert_eq!(loopback_home_notice(&[relay("https://signal.example", true)]), None);
        // 只有 loopback 候选（哪怕尚未选出 home）也要明示。
        let only = loopback_home_notice(&[relay("http://localhost:3340", false)]).expect("只有 loopback 候选应给提示");
        assert!(only.contains("loopback") && only.contains("外部设备无法经此") && only.contains("仅本机开发"), "{only}");
        // 混合候选里 loopback 实际被选为 home：同样明示。
        let selected = loopback_home_notice(&[relay("http://localhost:3340", true), relay("https://signal.example", false)]);
        let selected = selected.expect("loopback 被选为 home 应给提示");
        assert!(selected.contains("http://localhost:3340") && selected.contains("外部设备无法经此"), "{selected}");
        // 混合候选里非 loopback 当 home：loopback 只是普通候选，不告警。
        assert_eq!(loopback_home_notice(&[relay("http://localhost:3340", false), relay("https://signal.example", true)]), None);
        // 文本输出带提示、JSON 增加字段。
        let list = vec![relay("http://localhost:3340", true)];
        let text = human(&ConnectivityCtlResponse::Relays(list.clone()));
        assert!(text.contains("注意：") && text.contains("loopback") && text.contains("外部设备无法经此"), "{text}");
        let mut value = json!({ "Relays": list });
        attach_loopback_notice(&mut value, &loopback_home_notice(&list));
        assert!(value["loopback_home_notice"].as_str().unwrap().contains("外部设备无法经此"));
        let mut healthy = json!({ "Relays": [] });
        attach_loopback_notice(&mut healthy, &None);
        assert!(healthy.get("loopback_home_notice").is_none());
    }

    // covers: R288 F288-2
    #[test]
    fn relay_ls_human_text_has_no_home_wording_and_lists_pool_states() {
        let mut connected = relay("https://relay-a.example", true);
        connected.last_probe = Some(ProbeReport {
            kind: "relay".into(),
            target: "a".into(),
            url: "https://relay-a.example".into(),
            ok: true,
            steps: vec![],
            rtt_ms: Some(42),
            at: nexus_core_proto::Timestamp(1),
        });
        let mut failed = relay("https://relay-b.example", false);
        failed.connected = false;
        failed.last_error = Some("DNS 解析失败".into());
        let mut over = relay("https://relay-c.example", false);
        over.connected = false;
        over.last_error = Some("超出每端点 16 条上限未连接".into());
        let human_text = human(&ConnectivityCtlResponse::Relays(vec![connected.clone(), failed.clone(), over.clone()]));
        let lower = human_text.to_lowercase();
        assert!(!lower.contains("home") && !human_text.contains("主中继"), "人类可读文案不应出现 home/主中继：{human_text}");
        assert!(human_text.contains("中继池：共 3 个候选，已连接 1 个"), "{human_text}");
        assert!(human_text.contains("已连接") && human_text.contains("DNS 解析失败") && human_text.contains("超出每端点 16 条上限未连接"), "{human_text}");
        assert!(human_text.contains("最近延迟：42ms"), "{human_text}");
        // JSON 兼容字段保留（home 标记弃用语义，不改结构）。
        let value = serde_json::to_value(&connected).unwrap();
        assert_eq!(value["home"], true);
    }

    // covers: R291 F291-3
    #[test]
    fn fallback_notice_derived_from_relays_matches_switch_and_takeover_states() {
        let mut own = relay("https://own.example", false);
        own.source = "cli".into();
        own.connected = false;
        own.last_error = Some("连接失败".into());
        let mut fb = relay("http://127.0.0.1:4001", false);
        fb.source = "public".into();
        fb.connected = true;
        let (enabled, notice) = fallback_notice_from_relays(&[own.clone(), fb.clone()]);
        assert!(enabled);
        assert!(notice.contains("公共后备中继已开启") && notice.contains("已由公共后备接管"), "{notice}");
        // 关闭开关且没有公共候选项 -> on/off 推断为关闭文案。
        let mut own_ok = own.clone();
        own_ok.connected = true;
        own_ok.last_error = None;
        own_ok.source = "config".into();
        let (enabled, notice) = fallback_notice_from_relays(&[own_ok]);
        assert!(!enabled);
        assert!(notice.contains("公共后备中继已关闭"), "{notice}");
        assert!(!notice.to_lowercase().contains("home"), "{notice}");
    }

}
