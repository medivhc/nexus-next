//! 本地代理引擎（R142）的纯逻辑：Clash/Mihomo 订阅安全清洗、受控配置生成与 URL 脱敏。
//!
//! 遵循纯逻辑层约束：不接触文件系统、网络、系统时间或随机数源；端口与随机 secret 由运行时生成后传入。

use serde::{Deserialize, Serialize};

/// 单份订阅的最大允许字节数（8 MiB）。
pub const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;

/// 需要从不可信机场订阅中强制剥离的顶层键（小写归一化）。
/// 这些字段可能打开公网监听、抢占系统 TUN/DNS、注入脚本/MITM 或覆写受控端口与密钥。
const STRIPPED_TOP_LEVEL_KEYS: &[&str] = &[
    "port",
    "http-port",
    "http_port",
    "socks-port",
    "socks_port",
    "redir-port",
    "redir_port",
    "tproxy-port",
    "tproxy_port",
    "mixed-port",
    "mixed_port",
    "allow-lan",
    "allow_lan",
    "bind-address",
    "bind_address",
    "external-controller",
    "external_controller",
    "external-controller-unix",
    "external_controller_unix",
    "external-controller-tls",
    "external_controller_tls",
    "external-controller-pipe",
    "external_controller_pipe",
    "external-controller-cors",
    "external_controller_cors",
    "cors-allow-origins",
    "external-ui",
    "external_ui",
    "external-ui-name",
    "external_ui_name",
    "external-ui-url",
    "external_ui_url",
    "secret",
    "authentication",
    "tun",
    "ebpf",
    "iptables",
    "routing-mark",
    "routing_mark",
    "interface-name",
    "interface_name",
    "script",
    "mitm",
    "listeners",
    "ipv6",
    "dns",
    "sniffer",
];

/// 受控运行配置的绑定参数（由上层运行时分配随机回环端口与随机 secret）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeOptions {
    pub socks_port: u16,
    pub controller_port: u16,
    pub controller_secret: String,
    pub allow_ipv6: bool,
}

/// 订阅清洗结果与结构化摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeReport {
    pub sanitized_yaml: String,
    pub stripped_keys: Vec<String>,
    pub has_proxies: bool,
    pub has_proxy_providers: bool,
    pub has_proxy_groups: bool,
    pub has_rules: bool,
}

/// 校验并清洗一份 Clash / Mihomo YAML 订阅，生成只绑定 `127.0.0.1`、关闭 TUN/DNS 监听的受控配置。
pub fn sanitize_clash_subscription(raw: &str, opts: &SanitizeOptions) -> Result<SanitizeReport, String> {
    if opts.socks_port == 0 {
        return Err("本地代理 SOCKS5 端口不能为 0".into());
    }
    if opts.controller_port == 0 {
        return Err("本地代理控制端口不能为 0".into());
    }
    if opts.socks_port == opts.controller_port {
        return Err("SOCKS5 端口与控制端口不能相同".into());
    }
    if opts.controller_secret.len() < 16
        || !opts
            .controller_secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("控制接口 secret 必须至少 16 个 ASCII 字母数字字符".into());
    }

    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if text.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(format!("订阅内容超过上限（最大 {} MiB）", MAX_SUBSCRIPTION_BYTES / (1024 * 1024)));
    }
    let trimmed_start = text.trim_start();
    if trimmed_start.is_empty() {
        return Err("订阅内容为空".into());
    }
    let head_lower = trimmed_start
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if head_lower.starts_with("<!doctype") || head_lower.starts_with("<html") || head_lower.starts_with("<?xml") {
        return Err("订阅内容看起来是网页或错误页，而不是 Clash/Mihomo YAML 配置".into());
    }

    let mut body_lines = Vec::new();
    let mut stripped_keys = Vec::new();
    let mut skipping_block = false;
    let mut saw_content = false;
    let mut has_proxies = false;
    let mut has_proxy_providers = false;
    let mut has_proxy_groups = false;
    let mut has_rules = false;
    let mut has_mode = false;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();

        // 防止 YAML 多文档注入（仅允许开头的单个 `---`）。
        if trimmed == "---" || trimmed == "..." {
            if !saw_content && trimmed == "---" {
                continue;
            }
            if trimmed == "..." {
                break;
            }
            return Err("订阅包含多个 YAML 文档分隔符（---），已拒绝以防止覆盖安全配置".into());
        }

        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        let is_blank_or_comment = trimmed.is_empty() || trimmed.starts_with('#');

        if is_blank_or_comment {
            if !skipping_block {
                body_lines.push(line);
            }
            continue;
        }

        if is_indented || trimmed.starts_with('-') {
            if !skipping_block {
                saw_content = true;
                body_lines.push(line);
            }
            continue;
        }

        // 顶层 key: value 行
        saw_content = true;
        if let Some(key) = parse_top_level_key(line) {
            let key_lower = key.to_ascii_lowercase();
            if STRIPPED_TOP_LEVEL_KEYS.contains(&key_lower.as_str()) {
                skipping_block = true;
                if !stripped_keys.contains(&key_lower) {
                    stripped_keys.push(key_lower);
                }
                continue;
            }
            skipping_block = false;
            match key_lower.as_str() {
                "proxies" => has_proxies = true,
                "proxy-providers" | "proxy_providers" => has_proxy_providers = true,
                "proxy-groups" | "proxy_groups" => has_proxy_groups = true,
                "rules" => has_rules = true,
                "mode" => has_mode = true,
                _ => {}
            }
            body_lines.push(line);
        } else {
            if !skipping_block {
                body_lines.push(line);
            }
        }
    }

    if !has_proxies && !has_proxy_providers {
        return Err("订阅配置中缺少 proxies 或 proxy-providers 段落，请确认导入的是 Clash/Mihomo YAML 订阅".into());
    }

    let mut out = String::with_capacity(text.len() + 384);
    out.push_str("# Generated by Nexus local proxy engine (R142)\n");
    out.push_str(&format!("socks-port: {}\n", opts.socks_port));
    out.push_str("allow-lan: false\n");
    out.push_str("bind-address: \"127.0.0.1\"\n");
    if !has_mode {
        out.push_str("mode: rule\n");
    }
    out.push_str(&format!("ipv6: {}\n", if opts.allow_ipv6 { "true" } else { "false" }));
    out.push_str(&format!("external-controller: \"127.0.0.1:{}\"\n", opts.controller_port));
    out.push_str(&format!("secret: \"{}\"\n", opts.controller_secret));
    out.push_str("dns:\n  enable: false\n");
    out.push_str("tun:\n  enable: false\n");
    out.push('\n');
    for line in body_lines {
        out.push_str(line);
        out.push('\n');
    }

    Ok(SanitizeReport {
        sanitized_yaml: out,
        stripped_keys,
        has_proxies,
        has_proxy_providers,
        has_proxy_groups,
        has_rules,
    })
}

fn parse_top_level_key(line: &str) -> Option<&str> {
    let colon = line.find(':')?;
    let after = &line[colon + 1..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    let raw = line[..colon].trim();
    if raw.is_empty() {
        return None;
    }
    let unquoted = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(raw)
        .trim();
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted)
    }
}

/// 脱敏订阅地址：移除 userinfo、query（通常含 token/订阅密钥）与 fragment，仅保留 scheme、主机与路径。
pub fn redact_subscription_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return "<invalid-url>".into();
    };
    let scheme = &trimmed[..scheme_end];
    let rest = &trimmed[scheme_end + 3..];
    let before_query = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, ""),
    };
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let had_query = rest.contains('?');
    let safe_path = if path.len() > 24 {
        format!("{}…", &path[..24])
    } else {
        path.to_string()
    };
    if had_query {
        format!("{scheme}://{host_port}{safe_path}?<redacted>")
    } else {
        format!("{scheme}://{host_port}{safe_path}")
    }
}
