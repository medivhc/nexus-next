//! DNS 解析探测的结论（R155）：核心的探测报告 + 外壳知道的事实（VPN 是否运行、系统 Private DNS 设置）→
//! 用户看得懂的结论、事实与下一步。纯函数，界面只负责显示。
// covers: R155, R159

use nexus_wire::{DnsProbeAnswer, DnsProbeKind, DnsProbeRcode, DnsProbeReport};
use serde::Deserialize;
use serde_json::{json, Value};

/// 用户常把 App 里的完整地址贴进来（`http://web.home.internal:8080/x`、`win-host.internal:47989`）：只取主机名。
pub fn host_of(input: &str) -> String {
    let mut text = input.trim();
    if let Some((_, rest)) = text.split_once("://") {
        text = rest;
    }
    text = text.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((_, host)) = text.rsplit_once('@') {
        text = host;
    }
    if let Some((host, port)) = text.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            text = host;
        }
    }
    text.trim().to_string()
}

/// 外壳给出的事实。
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// VPN 网卡是否已建立。
    pub vpn_running: bool,
    /// 当前接管范围是否为全量（与网卡上 DNS 的处理一致）。
    pub full_capture: bool,
    /// `Settings.Global.private_dns_mode`：`off` / `opportunistic` / `hostname`；读不到时为空。
    pub private_dns_mode: String,
    /// `Settings.Global.private_dns_specifier`（`hostname` 模式下的 DoT 服务器）。
    pub private_dns_specifier: String,
}

/// 探测没能拿到核心报告的原因。
pub enum Failure {
    /// 控制套接字连不上、超时。
    Unreachable(String),
}

fn level_rank(level: &str) -> u8 {
    match level {
        "fail" => 2,
        "warn" => 1,
        _ => 0,
    }
}

fn addrs(answer: &DnsProbeAnswer) -> String {
    answer.addrs.iter().map(ToString::to_string).collect::<Vec<_>>().join("、")
}

fn rcode_text(answer: &DnsProbeAnswer) -> String {
    match answer.rcode {
        DnsProbeRcode::Ok if answer.addrs.is_empty() => "成功，无记录".into(),
        DnsProbeRcode::Ok => format!("成功：{}{}", addrs(answer), if answer.fake_ip { "（Nexus 临时地址）" } else { "" }),
        DnsProbeRcode::Nxdomain => "NXDOMAIN（名字不存在）".into(),
        DnsProbeRcode::Servfail => "SERVFAIL（解析失败）".into(),
        DnsProbeRcode::Timeout => "超时".into(),
        DnsProbeRcode::Other => "无法识别的回应".into(),
    }
}

/// Private DNS 的提示：（level, 一句话, 下一步）。
fn private_dns_hint(facts: &Facts) -> (String, Option<(&'static str, String)>, Option<String>) {
    match facts.private_dns_mode.as_str() {
        "hostname" => {
            let server = facts.private_dns_specifier.trim();
            let server = if server.is_empty() { "指定的服务器".to_string() } else { server.to_string() };
            (
                format!("已开启，指定 {server}"),
                Some((
                    "warn",
                    format!(
                        "系统私人 DNS 指定了 {server}：App 的查询会直接发给它（DNS over TLS），绕过 Nexus 的名字服务 198.18.0.2，\
                         .internal 名字因此解析失败，即使上面的探测结果正常。"
                    ),
                )),
                Some("打开系统设置 → 网络和互联网 → 私人 DNS，改为“自动”或“关闭”后，在 App 里重新连接".into()),
            )
        }
        "opportunistic" => (
            "自动".into(),
            Some(("ok", "系统私人 DNS 为“自动”：通常会退回使用 VPN 的名字服务；若 App 里仍解析失败，可临时改为“关闭”再试。".into())),
            None,
        ),
        "off" => ("关闭".into(), None, None),
        "" => ("系统默认（未改过，通常为“自动”）".into(), None, None),
        other => (format!("未知模式 {other}"), None, None),
    }
}

/// 合成结论。`result` 是核心的探测报告，或拿不到报告的原因。
pub fn explain(result: Result<&DnsProbeReport, Failure>, facts: &Facts) -> Value {
    let (verdict, mut level, title, mut details, mut next): (&str, &str, String, Vec<String>, Vec<String>) = match result {
        Err(Failure::Unreachable(error)) if !facts.vpn_running => (
            "vpn_off",
            "fail",
            "Nexus VPN 没有运行，App 的解析不会经过 Nexus".into(),
            vec![format!("核心：{error}")],
            vec!["在首页启动 VPN 后再探测".into()],
        ),
        Err(Failure::Unreachable(error)) => (
            "core_unreachable",
            "fail",
            "连不上 Nexus 核心，无法探测".into(),
            vec![format!("核心：{error}")],
            vec!["稍等几秒后重试；仍失败时到“诊断”查看核心日志".into()],
        ),
        Ok(report) => from_report(report, facts),
    };
    let (mode_text, hint, hint_next) = private_dns_hint(facts);
    let mut private = json!({ "mode": facts.private_dns_mode, "text": mode_text, "warning": null });
    if let Some((hint_level, text)) = hint {
        // 只有名字要经 Nexus 名字服务（.internal 或被接管）时，指定服务器的私人 DNS 才真正有影响；但公网名字也照样提示。
        if level_rank(hint_level) > level_rank(level) {
            level = hint_level;
        }
        private["warning"] = Value::String(text.clone());
        details.push(text);
    }
    if let Some(step) = hint_next {
        next.insert(0, step);
    }
    json!({
        "ok": true,
        "verdict": verdict,
        "level": level,
        "title": title,
        "details": details,
        "next_steps": next,
        "private_dns": private,
    })
}

fn from_report(r: &DnsProbeReport, facts: &Facts) -> (&'static str, &'static str, String, Vec<String>, Vec<String>) {
    let mut details = vec![
        format!("A 记录：{}", rcode_text(&r.a)),
        format!(
            "AAAA 记录：{}{}",
            rcode_text(&r.aaaa),
            if matches!(r.kind, DnsProbeKind::Service { .. } | DnsProbeKind::DeviceOnly { .. }) && r.aaaa.addrs.is_empty() {
                "（.internal 只分配 IPv4 临时地址，属预期）"
            } else {
                ""
            }
        ),
    ];
    if let (Some(net), Some(server)) = (&r.tun_net, r.dns_server) {
        details.push(format!("Nexus 网段 {net}，名字服务 {server}"));
    }
    if !r.tun_enabled {
        return (
            "vpn_off",
            "fail",
            "Nexus 的虚拟网卡没有启用，名字服务不工作".into(),
            details,
            vec!["在首页启动 VPN 后再探测".into()],
        );
    }
    if !facts.vpn_running {
        details.push("外壳显示 VPN 未运行，App 的查询不会到达 Nexus".into());
    }
    if let Some(id) = r.dns_rule.strip_prefix("block_nxdomain:").or_else(|| r.dns_rule.strip_prefix("block_nodata:")) {
        return (
            "blocked_by_rule",
            "warn",
            format!("被 DNS 规则 {id} 拦截"),
            details,
            vec![format!("不需要拦截时删除这条规则：nexus dns rm {id}")],
        );
    }
    match &r.kind {
        DnsProbeKind::DeviceOnly { device, device_known: false } => (
            "unknown_device",
            "fail",
            format!("网络里没有叫 {device} 的设备"),
            details,
            vec!["核对设备名（在“设备与服务”里查看）；新设备需先入网".into()],
        ),
        DnsProbeKind::DeviceOnly { device, .. } => {
            if r.a.rcode == DnsProbeRcode::Ok && r.a.fake_ip {
                (
                    "device_address_ok",
                    "ok",
                    format!("{} 已解析到 {device} 的设备地址 {}", r.name, addrs(&r.a)),
                    details,
                    vec![
                        format!(
                            "设备地址只放行 {device} 用端口组发布的端口：Moonlight/Sunshine 这类多端口应用，请在 {device} 上执行 \
                             nexus publish moonlight --ports 47984/tcp,47989/tcp,48010/tcp,47998-48000/udp（按应用实际用的端口）"
                        ),
                        format!("仍连不上时在电脑上执行 nexus route explain {device}.internal:<端口>，查看这个端口属于哪个组或为何被拒绝"),
                        format!("只用一个端口的服务也可以写成 <服务>.{device}.internal"),
                    ],
                )
            } else {
                (
                    "internal_failed",
                    "fail",
                    format!("{} 没有解析成功（{}）", r.name, rcode_text(&r.a)),
                    details,
                    vec!["重新连接 VPN 后再试；仍失败时到“诊断”查看核心日志".into()],
                )
            }
        }
        DnsProbeKind::BadInternal => (
            "bad_internal_name",
            "fail",
            format!("{} 不是有效的 Nexus 名字：格式应为 <服务>.<设备>.internal", r.name),
            details,
            vec!["检查是否多写或少写了一段".into()],
        ),
        DnsProbeKind::Service { device, device_known: false, .. } => (
            "unknown_device",
            "fail",
            format!("网络里没有叫 {device} 的设备"),
            details,
            vec!["核对设备名（在“设备与服务”里查看）；新设备需先入网".into()],
        ),
        DnsProbeKind::Service { service, device, .. } => {
            if r.a.rcode == DnsProbeRcode::Ok && r.a.fake_ip {
                (
                    "internal_ok",
                    "ok",
                    format!("{} 已解析到 Nexus 临时地址 {}", r.name, addrs(&r.a)),
                    details,
                    vec![format!(
                        "仍连不上时到“设备与服务”检查 {device} 是否在线、是否向本机发布了 {service}，以及 App 用的端口"
                    )],
                )
            } else {
                (
                    "internal_failed",
                    "fail",
                    format!("{} 没有解析成功（{}）", r.name, rcode_text(&r.a)),
                    details,
                    vec!["重新连接 VPN 后再试；仍失败时到“诊断”查看核心日志".into()],
                )
            }
        }
        DnsProbeKind::Public => public(r, details),
    }
}

fn public(r: &DnsProbeReport, mut details: Vec<String>) -> (&'static str, &'static str, String, Vec<String>, Vec<String>) {
    let route = route_text(&r.route);
    details.push(format!("路由：{route}"));
    if r.dns_rule.starts_with("override:") {
        details.push(format!("DNS 规则 {} 改写了这个名字", &r.dns_rule["override:".len()..]));
    }
    if r.a.fake_ip {
        return (
            "captured",
            "ok",
            format!("{} 由 Nexus 接管，返回临时地址 {}（实际按“{route}”出去）", r.name, addrs(&r.a)),
            details,
            Vec::new(),
        );
    }
    match r.a.rcode {
        DnsProbeRcode::Ok if !r.a.addrs.is_empty() || !r.aaaa.addrs.is_empty() => (
            "upstream_ok",
            "ok",
            format!("{} 经系统上游解析成功", r.name),
            details,
            Vec::new(),
        ),
        DnsProbeRcode::Ok => (
            "upstream_ok",
            "warn",
            format!("{} 存在，但没有地址记录", r.name),
            details,
            vec!["核对名字是否正确".into()],
        ),
        DnsProbeRcode::Nxdomain => (
            "upstream_nxdomain",
            "fail",
            format!("上游说 {} 不存在（NXDOMAIN）", r.name),
            details,
            vec!["检查拼写；内网名字请用 <服务>.<设备>.internal".into()],
        ),
        DnsProbeRcode::Timeout => (
            "upstream_timeout",
            "fail",
            format!("上游解析 {} 超时", r.name),
            details,
            vec!["检查手机当前网络是否可用，稍后重试".into()],
        ),
        DnsProbeRcode::Servfail | DnsProbeRcode::Other => (
            "upstream_servfail",
            "fail",
            format!("上游解析 {} 失败（SERVFAIL）", r.name),
            details,
            vec!["换个网络或稍后重试；持续失败时检查系统 DNS 设置".into()],
        ),
    }
}

fn route_text(route: &str) -> String {
    let outbound = |key: &str| -> String {
        match key.split_once(':') {
            None if key == "direct" => "直连".into(),
            None if key == "reject" => "拒绝".into(),
            Some(("exit", device)) => format!("经 {device} 出去"),
            Some(("socks5", up)) => format!("经上游代理 {up}"),
            Some(("policy", name)) => format!("按出口策略 {name}"),
            Some(("adaptive", list)) => format!("在直连和 {list} 之间自适应"),
            _ => key.to_string(),
        }
    };
    if route == "device" {
        "设备地址（只放行已发布的端口组）".into()
    } else if let Some(rest) = route.strip_prefix("default:") {
        format!("默认出站（{}）", outbound(rest))
    } else if let Some((index, rest)) = route.strip_prefix("rule:").and_then(|r| r.split_once(':')) {
        format!("第 {index} 条规则（{}）", outbound(rest))
    } else {
        route.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn answer(rcode: DnsProbeRcode, addrs: &[IpAddr], fake_ip: bool) -> DnsProbeAnswer {
        DnsProbeAnswer { rcode, addrs: addrs.to_vec(), fake_ip }
    }

    fn report(name: &str, kind: DnsProbeKind, a: DnsProbeAnswer) -> DnsProbeReport {
        DnsProbeReport {
            name: name.into(),
            kind,
            tun_enabled: true,
            tun_net: Some("198.18.0.0/16".into()),
            dns_server: Some([198, 18, 0, 2].into()),
            full_capture: false,
            dns_rule: "private_internal".into(),
            route: "default:direct".into(),
            a,
            aaaa: answer(DnsProbeRcode::Ok, &[], false),
        }
    }

    fn running() -> Facts {
        Facts { vpn_running: true, private_dns_mode: "off".into(), ..Facts::default() }
    }

    fn text(v: &Value) -> String {
        v.to_string()
    }

    #[test]
    fn device_only_names_resolve_to_the_device_address_and_explain_port_groups() {
        let fake: IpAddr = [198, 18, 0, 7].into();
        let r = report(
            "win-host.internal",
            DnsProbeKind::DeviceOnly { device: "win-host".into(), device_known: true },
            answer(DnsProbeRcode::Ok, &[fake], true),
        );
        let v = explain(Ok(&r), &running());
        assert_eq!((v["verdict"].as_str(), v["level"].as_str()), (Some("device_address_ok"), Some("ok")));
        let title = v["title"].as_str().unwrap();
        assert!(title.contains("设备地址") && title.contains("198.18.0.7"), "{title}");
        let all = text(&v);
        assert!(all.contains("nexus publish moonlight --ports") && all.contains("route explain win-host.internal"), "{all}");
        assert!(all.contains("预期"), "AAAA 为空是预期：{all}");

        let unknown = report(
            "nosuch.internal",
            DnsProbeKind::DeviceOnly { device: "nosuch".into(), device_known: false },
            answer(DnsProbeRcode::Nxdomain, &[], false),
        );
        let v = explain(Ok(&unknown), &running());
        assert_eq!(v["verdict"], "unknown_device");
        assert!(text(&v).contains("没有叫 nosuch 的设备"));
    }

    #[test]
    fn internal_service_names() {
        let fake: IpAddr = [198, 18, 0, 9].into();
        let ok = report(
            "web.home.internal",
            DnsProbeKind::Service { service: "web".into(), device: "home".into(), device_known: true },
            answer(DnsProbeRcode::Ok, &[fake], true),
        );
        let v = explain(Ok(&ok), &running());
        assert_eq!((v["verdict"].as_str(), v["level"].as_str()), (Some("internal_ok"), Some("ok")));
        assert!(v["title"].as_str().unwrap().contains("198.18.0.9"));
        assert!(text(&v).contains("属预期"), "AAAA 为空要说明是预期");

        let unknown = report(
            "web.nosuch.internal",
            DnsProbeKind::Service { service: "web".into(), device: "nosuch".into(), device_known: false },
            answer(DnsProbeRcode::Nxdomain, &[], false),
        );
        assert_eq!(explain(Ok(&unknown), &running())["verdict"], "unknown_device");

        let bad = report("a.b.c.internal", DnsProbeKind::BadInternal, answer(DnsProbeRcode::Nxdomain, &[], false));
        assert_eq!(explain(Ok(&bad), &running())["verdict"], "bad_internal_name");
    }

    #[test]
    fn upstream_outcomes() {
        let public = |rcode, addrs: &[IpAddr], fake| report("x.test", DnsProbeKind::Public, answer(rcode, addrs, fake));
        let cases = [
            (public(DnsProbeRcode::Ok, &[[192, 0, 2, 1].into()], false), "upstream_ok", "ok"),
            (public(DnsProbeRcode::Nxdomain, &[], false), "upstream_nxdomain", "fail"),
            (public(DnsProbeRcode::Servfail, &[], false), "upstream_servfail", "fail"),
            (public(DnsProbeRcode::Timeout, &[], false), "upstream_timeout", "fail"),
            (public(DnsProbeRcode::Ok, &[[198, 18, 0, 5].into()], true), "captured", "ok"),
        ];
        for (r, verdict, level) in cases {
            let v = explain(Ok(&r), &running());
            assert_eq!((v["verdict"].as_str(), v["level"].as_str()), (Some(verdict), Some(level)), "{v}");
        }
        let mut routed = public(DnsProbeRcode::Ok, &[[198, 18, 0, 5].into()], true);
        routed.route = "rule:2:exit:jp".into();
        assert!(explain(Ok(&routed), &running())["title"].as_str().unwrap().contains("经 jp 出去"));
    }

    #[test]
    fn rules_vpn_and_core_state() {
        let mut r = report("x.ads.test", DnsProbeKind::Public, answer(DnsProbeRcode::Nxdomain, &[], false));
        r.dns_rule = "block_nxdomain:ads".into();
        let v = explain(Ok(&r), &running());
        assert_eq!(v["verdict"], "blocked_by_rule");
        assert!(text(&v).contains("nexus dns rm ads"));

        let mut off = report("web.home.internal", DnsProbeKind::BadInternal, answer(DnsProbeRcode::Servfail, &[], false));
        off.tun_enabled = false;
        assert_eq!(explain(Ok(&off), &running())["verdict"], "vpn_off");

        let stopped = Facts::default();
        assert_eq!(explain(Err(Failure::Unreachable("x".into())), &stopped)["verdict"], "vpn_off");
        assert_eq!(explain(Err(Failure::Unreachable("x".into())), &running())["verdict"], "core_unreachable");
    }

    #[test]
    fn private_dns_interference() {
        let fake: IpAddr = [198, 18, 0, 9].into();
        let ok = report(
            "web.home.internal",
            DnsProbeKind::Service { service: "web".into(), device: "home".into(), device_known: true },
            answer(DnsProbeRcode::Ok, &[fake], true),
        );
        let strict = Facts {
            vpn_running: true,
            private_dns_mode: "hostname".into(),
            private_dns_specifier: "dns.google".into(),
            ..Facts::default()
        };
        let v = explain(Ok(&ok), &strict);
        assert_eq!(v["level"], "warn", "指定服务器的私人 DNS 至少是警告");
        let warning = v["private_dns"]["warning"].as_str().unwrap();
        assert!(warning.contains("dns.google") && warning.contains("198.18.0.2"), "{warning}");
        assert!(v["next_steps"][0].as_str().unwrap().contains("私人 DNS"));

        let auto = Facts { vpn_running: true, private_dns_mode: "opportunistic".into(), ..Facts::default() };
        let v = explain(Ok(&ok), &auto);
        assert_eq!(v["level"], "ok");
        assert!(v["private_dns"]["warning"].as_str().unwrap().contains("自动"));

        let v = explain(Ok(&ok), &running());
        assert!(v["private_dns"]["warning"].is_null());
        let unset = Facts { vpn_running: true, ..Facts::default() };
        let v = explain(Ok(&ok), &unset);
        assert!(v["private_dns"]["text"].as_str().unwrap().contains("系统默认"));
        assert!(v["private_dns"]["warning"].is_null());
    }

    #[test]
    fn pasted_addresses_are_reduced_to_the_host_name() {
        for (input, host) in [
            ("win-host.internal", "win-host.internal"),
            (" win-host.internal:47989 ", "win-host.internal"),
            ("http://web.home.internal:8080/path?q=1", "web.home.internal"),
            ("ssh://me@shell.home.internal", "shell.home.internal"),
            ("Web.Home.internal.", "Web.Home.internal."),
        ] {
            assert_eq!(host_of(input), host, "{input}");
        }
    }
}
