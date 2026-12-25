//! 常驻程序启动参数摘要与“待重启生效”标记（R154）。
//!
//! 摘要只观测：键是稳定的字符串（`relay`、`tun` 等），值已脱敏。读取时与系统级保活（R146）的安装记录比较，
//! 参数不同或可执行文件已被替换时给出待重启标记。不提供远程修改启动参数。

use crate::{autostart, Cli, Cmd};
use nexus_core_proto::Timestamp;
use nexus_wire::management::{DaemonLaunch, LaunchParam, PendingRestart};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const OFF: &str = "off";

fn param(key: &str, value: impl Into<String>) -> LaunchParam {
    LaunchParam { key: key.to_string(), value: value.into() }
}

fn flag(on: bool) -> &'static str {
    if on { "true" } else { "false" }
}

/// URL 脱敏：去掉用户名口令与查询串、片段；不像 URL 的值原样返回（例如 `default`、`disabled`）。
pub fn redact_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else { return raw.to_string() };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => format!("***@{host}"),
        None => authority.to_string(),
    };
    let cut = tail.find(['?', '#']);
    let path = &tail[..cut.unwrap_or(tail.len())];
    let suffix = if cut.is_some() { "?…" } else { "" };
    format!("{scheme}://{authority}{path}{suffix}")
}

fn list(values: &[String], default: &str) -> String {
    if values.is_empty() {
        default.to_string()
    } else {
        values.iter().map(|v| redact_url(v)).collect::<Vec<_>>().join(", ")
    }
}

/// `nexus daemon` 的启动参数摘要；不是常驻程序命令时为 `None`。
pub fn params(cmd: &Cmd) -> Option<Vec<LaunchParam>> {
    let Cmd::Daemon {
        action: None,
        job_admission_budget,
        name, local_only, relay, relay_only, egress_proxy, allow_virtual_direct, no_discovery, rendezvous, serve_relay, relay_bind, gateway,
        no_scheduling, agent_socket, proxy, tun, tun_net, host_group, anchor,
        #[cfg(target_os = "linux")]
        managed_services,
        ..
    } = cmd
    else {
        return None;
    };
    let mut out = vec![
        param("name", name.clone().unwrap_or_else(|| "default".into())),
        param("local_only", flag(*local_only)),
        // --local-only 时不用中继与地址发现：如实写关闭，而不是 default。
        param("relay", if *local_only { OFF.to_string() } else { list(relay, "default") }),
        param("relay_only", flag(*relay_only)),
        // 出站代理只记脱敏形态（env/off/脱敏 URL），口令不进摘要（R197）。
        param("egress_proxy", match egress_proxy.as_deref() {
            Some(spec) => redact_url(spec),
            // 未给参数但兼容开关开着时实际经代理，摘要如实写 env（R197）。
            None if std::env::var_os("NEXUS_RELAY_PROXY_FROM_ENV").is_some_and(|v| v == "1") => "env".into(),
            None => OFF.into(),
        }),
        param("allow_virtual_direct", flag(*allow_virtual_direct)),
        param("discovery", if *no_discovery || *local_only { OFF } else { "default" }),
        param("rendezvous", list(rendezvous, "default")),
        param("serve_relay", if *serve_relay { relay_bind.clone().unwrap_or_else(|| "0.0.0.0:3340".into()) } else { OFF.into() }),
        param("gateway", flag(*gateway)),
        param("proxy", proxy.clone().unwrap_or_else(|| OFF.into())),
        param("tun", tun.clone().unwrap_or_else(|| OFF.into())),
        param("tun_net", if tun.is_some() { tun_net.clone() } else { OFF.into() }),
        param(
            "anchor",
            match (&anchor.anchor, &anchor.anchor_dev) {
                (Some(domain), _) => domain.clone(),
                (None, Some(dev)) => format!("dev {dev}"),
                (None, None) => OFF.into(),
            },
        ),
        param("host_group", host_group.clone().unwrap_or_else(|| OFF.into())),
        param("agent_socket", agent_socket.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "default".into())),
    ];
    #[cfg(target_os = "linux")]
    out.push(param(
        "managed_services",
        if managed_services.is_empty() {
            OFF.to_string()
        } else {
            managed_services.iter().map(|b| b.describe()).collect::<Vec<_>>().join(", ")
        },
    ));
    if anchor.acme_contact.is_some() {
        // 联系邮箱是个人信息：只说有没有。
        out.push(param("acme_contact", "set"));
    }
    if anchor.tls_cert.is_some() {
        out.push(param("tls_cert", "set"));
    }
    if *no_scheduling {
        out.push(param("scheduling", OFF));
    }
    if *job_admission_budget {
        out.push(param("job_admission_budget", "experimental"));
    }
    Some(out)
}

/// 按完整参数（可执行文件之后，`[--data-dir 目录] daemon …`）求摘要，用于比较安装记录。
pub fn params_from_args(args: &[String]) -> Result<Vec<LaunchParam>, String> {
    let argv = std::iter::once("nexus".to_string()).chain(args.iter().cloned());
    let cli = <Cli as clap::Parser>::try_parse_from(argv).map_err(|e| e.render().to_string())?;
    params(&cli.cmd).ok_or_else(|| "安装记录里不是常驻程序的参数".to_string())
}

/// 重启服务的命令（按安装记录里的守护方式与范围）。
pub fn restart_command(manager: &str, scope: &str) -> Option<String> {
    let system = scope == "system";
    Some(match manager {
        "systemd-user" => format!("systemctl --user restart {}", autostart::SYSTEMD_UNIT),
        "systemd-system" => format!("sudo systemctl restart {}", autostart::SYSTEMD_UNIT),
        "launchd" if system => format!("sudo launchctl kickstart -k system/{}", autostart::LAUNCHD_LABEL),
        "launchd" => format!("launchctl kickstart -k gui/$(id -u)/{}", autostart::LAUNCHD_LABEL),
        "schtasks" => format!("schtasks /End /TN {0} && schtasks /Run /TN {0}", autostart::TASK_NAME),
        _ => return None,
    })
}

fn record_restart(record: &Value) -> Option<String> {
    restart_command(record["manager"].as_str()?, record["scope"].as_str().unwrap_or("user"))
}

/// 比较运行中的参数与安装记录，再看可执行文件是否被替换。
pub fn pending_restart(running: &[LaunchParam], record: Option<&Value>, exe_replaced: bool) -> Vec<PendingRestart> {
    let mut out = Vec::new();
    if let Some(record) = record {
        let manager = record["manager"].as_str().unwrap_or("unknown");
        let args: Option<Vec<String>> = record["args"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect());
        match args.as_deref().map(params_from_args) {
            Some(Ok(installed)) => {
                let mut keys: Vec<&str> = Vec::new();
                for p in running.iter().chain(installed.iter()) {
                    let ours = running.iter().find(|r| r.key == p.key).map(|r| &r.value);
                    let theirs = installed.iter().find(|r| r.key == p.key).map(|r| &r.value);
                    if ours != theirs && !keys.contains(&p.key.as_str()) {
                        keys.push(&p.key);
                    }
                }
                if !keys.is_empty() {
                    let detail = keys
                        .iter()
                        .map(|k| {
                            let get = |l: &[LaunchParam]| {
                                l.iter().find(|p| p.key == *k).map(|p| p.value.clone()).unwrap_or_else(|| "—".into())
                            };
                            format!("{k}: 运行中 {} → 服务定义 {}", get(running), get(&installed))
                        })
                        .collect::<Vec<_>>()
                        .join("；");
                    out.push(PendingRestart {
                        kind: "supervisor_args".into(),
                        detail: format!("系统级保活（{manager}）定义的参数与运行中的不同，下次由服务启动时生效：{detail}"),
                        next_step: record_restart(record),
                    });
                }
            }
            Some(Err(_)) | None => out.push(PendingRestart {
                kind: "supervisor_args".into(),
                detail: format!("读不懂系统级保活（{manager}）的安装记录，无法比较参数"),
                next_step: Some("nexus daemon status".into()),
            }),
        }
    }
    if exe_replaced {
        out.push(PendingRestart {
            kind: "binary_replaced".into(),
            detail: "运行中的 nexus 可执行文件已被替换（例如升级后还没重启），重启后才用新版本".into(),
            next_step: record.and_then(record_restart).or_else(|| Some("重启 nexus daemon".into())),
        });
    }
    out
}

/// Linux 上 `/proc/self/exe` 指向的文件被替换或删除后，链接目标以 ` (deleted)` 结尾。
pub fn link_says_replaced(link: &Path) -> bool {
    link.to_string_lossy().ends_with(" (deleted)")
}

fn exe_replaced() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link("/proc/self/exe").is_ok_and(|l| link_says_replaced(&l))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn read_record(data_dir: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(data_dir.join("autostart.json")).ok()?).ok()
}

/// 常驻程序启动时调用：返回每次读取时生成摘要的函数。
pub fn source(params: Vec<LaunchParam>, data_dir: PathBuf, started_at: Timestamp) -> impl Fn() -> DaemonLaunch {
    move || {
        let record = read_record(&data_dir);
        DaemonLaunch {
            started_at,
            version: env!("CARGO_PKG_VERSION").to_string(),
            supervisor: autostart::supervisor().manager.to_string(),
            pending_restart: pending_restart(&params, record.as_ref(), exe_replaced()),
            params: params.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    // covers: R154
    use super::*;
    use serde_json::json;

    fn parse(args: &[&str]) -> Vec<LaunchParam> {
        params_from_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    fn value<'a>(p: &'a [LaunchParam], key: &str) -> &'a str {
        &p.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("缺少 {key}")).value
    }

    #[test]
    fn summary_covers_l2_parameters_with_defaults() {
        let p = parse(&["daemon"]);
        for key in ["relay", "rendezvous", "discovery", "tun", "proxy", "anchor", "serve_relay", "gateway"] {
            assert!(p.iter().any(|x| x.key == key), "{key}");
        }
        assert_eq!(value(&p, "relay"), "default");
        assert_eq!(value(&p, "tun"), OFF);
        assert_eq!(value(&p, "tun_net"), OFF);
        let p = parse(&["--data-dir", "/d", "daemon", "--tun", "nx0", "--proxy", "127.0.0.1:1080", "--serve-relay", "--no-discovery"]);
        assert_eq!(value(&p, "tun"), "nx0");
        assert_eq!(value(&p, "tun_net"), "198.18.0.0/16");
        assert_eq!(value(&p, "proxy"), "127.0.0.1:1080");
        assert_eq!(value(&p, "serve_relay"), "0.0.0.0:3340");
        assert_eq!(value(&p, "discovery"), OFF);
    }

    #[test]
    fn secrets_never_leave_the_summary() {
        assert_eq!(redact_url("https://alice:hunter2@relay.example:8443/r?token=s3cret#x"), "https://***@relay.example:8443/r?…");
        assert_eq!(redact_url("http://127.0.0.1:9/pkarr"), "http://127.0.0.1:9/pkarr");
        assert_eq!(redact_url("disabled"), "disabled");
        let p = parse(&[
            "daemon", "--relay", "https://u:pw@r.example/?k=v", "--rendezvous", "https://x:y@pk.example/pkarr?key=s3cret",
            "--anchor", "bewith.link", "--acme-contact", "me@example.com",
        ]);
        let all = format!("{p:?}");
        for secret in ["pw", "s3cret", "me@example.com", "x:y"] {
            assert!(!all.contains(secret), "{secret} 泄露：{all}");
        }
        assert_eq!(value(&p, "acme_contact"), "set");
        assert_eq!(value(&p, "anchor"), "bewith.link");
    }

    #[test]
    fn experimental_job_budget_is_explicit_and_preserved_by_supervisor_args() {
        let ordinary = parse(&["daemon"]);
        assert!(!ordinary.iter().any(|p| p.key == "job_admission_budget"));
        let flags = vec!["--job-admission-budget".to_string()];
        assert!(autostart::validate_daemon_args(&flags).is_ok());
        let installed_args = autostart::full_args(Path::new("/d"), &flags);
        assert!(installed_args.iter().any(|arg| arg == "--job-admission-budget"));
        let running = parse(&["daemon", "--job-admission-budget"]);
        assert_eq!(value(&running, "job_admission_budget"), "experimental");
        let record = json!({"manager":"systemd-user","args":installed_args});
        assert!(pending_restart(&running, Some(&record), false).is_empty());
        assert!(pending_restart(&ordinary, Some(&record), false)[0].detail.contains("job_admission_budget"));
    }

    #[test]
    fn supervisor_definition_that_differs_is_pending_restart() {
        let running = parse(&["daemon", "--name", "home", "--relay", "disabled"]);
        let same = json!({ "manager": "systemd-user", "args": ["--data-dir", "/d", "daemon", "--name", "home", "--relay", "disabled"] });
        assert!(pending_restart(&running, Some(&same), false).is_empty());
        let changed = json!({ "manager": "systemd-user", "args": ["--data-dir", "/d", "daemon", "--name", "home", "--tun", "nx0"] });
        let p = pending_restart(&running, Some(&changed), false);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].kind, "supervisor_args");
        assert!(p[0].detail.contains("tun") && p[0].detail.contains("relay"), "{}", p[0].detail);
        assert_eq!(p[0].next_step.as_deref(), Some("systemctl --user restart nexus.service"));
        assert!(pending_restart(&running, None, false).is_empty());
        let garbled = json!({ "manager": "launchd", "args": ["daemon", "--bogus"] });
        assert_eq!(pending_restart(&running, Some(&garbled), false)[0].next_step.as_deref(), Some("nexus daemon status"));
    }

    #[test]
    fn replaced_binary_is_pending_restart() {
        assert!(link_says_replaced(Path::new("/usr/bin/nexus (deleted)")));
        assert!(!link_says_replaced(Path::new("/usr/bin/nexus")));
        let p = pending_restart(&[], Some(&json!({ "manager": "systemd-system", "args": ["daemon"] })), true);
        let replaced = p.iter().find(|p| p.kind == "binary_replaced").unwrap();
        assert_eq!(replaced.next_step.as_deref(), Some("sudo systemctl restart nexus.service"));
    }
}
