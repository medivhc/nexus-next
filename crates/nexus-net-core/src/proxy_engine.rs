//! 本地代理引擎（R142）的纯逻辑：Clash/Mihomo 订阅安全清洗、受控配置生成与 URL 脱敏。
//!
//! 遵循纯逻辑层约束：不接触文件系统、网络、系统时间或随机数源；端口与随机 secret 由运行时生成后传入。

use serde::{Deserialize, Serialize};
use core::net::IpAddr;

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
    pub proxy_count: usize,
    pub has_proxy_providers: bool,
    pub has_proxy_groups: bool,
    pub has_rules: bool,
    /// 清洗后实际生效的运行模式（`rule` / `global` / `direct`）。
    /// 订阅自带 `mode: global` 时 rules 段即使保留也不会被引擎执行，
    /// 状态面必须能看出这一点，否则用户只会觉得「规则没生效」。
    pub mode: String,
    pub rule_count: usize,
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

    let mut body_lines: Vec<String> = Vec::new();
    let mut stripped_keys = Vec::new();
    let mut skipping_block = false;
    let mut saw_content = false;
    let mut has_proxies = false;
    let mut proxy_count: usize = 0;
    let mut has_proxy_providers = false;
    let mut has_proxy_groups = false;
    let mut rule_count: usize = 0;
    let mut in_rules = false;
    let mut mode_line_index: Option<usize> = None;
    let mut raw_mode: Option<String> = None;

    // B-1 / B-5：追踪 proxies 段落，精确统计节点数并为缺少 skip-cert-verify 的 hysteria2 节点补默认值。
    let mut in_proxies = false;
    let mut proxy_item_indent: Option<usize> = None;
    let mut current_proxy: Vec<String> = Vec::new();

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
                if in_proxies && !current_proxy.is_empty() {
                    current_proxy.push(line.to_string());
                } else {
                    body_lines.push(line.to_string());
                }
            }
            continue;
        }

        if is_indented || trimmed.starts_with('-') {
            if !skipping_block {
                saw_content = true;
                if in_proxies {
                    let indent = leading_spaces(line);
                    let is_seq_item = is_yaml_seq_item(trimmed);
                    let is_new_proxy = is_seq_item
                        && match proxy_item_indent {
                            None => {
                                proxy_item_indent = Some(indent);
                                true
                            }
                            Some(expected) => indent == expected,
                        };
                    if is_new_proxy {
                        flush_proxy_item(&mut current_proxy, &mut body_lines);
                        proxy_count = proxy_count.saturating_add(1);
                    }
                    if !current_proxy.is_empty() || is_new_proxy {
                        current_proxy.push(line.to_string());
                    } else {
                        body_lines.push(line.to_string());
                    }
                } else {
                    if in_rules && is_yaml_seq_item(trimmed) {
                        rule_count = rule_count.saturating_add(1);
                    }
                    body_lines.push(line.to_string());
                }
            }
            continue;
        }

        // 顶层 key: value 行 — 离开之前的 proxies/rules 段落时先落盘最后一个节点。
        if in_proxies {
            flush_proxy_item(&mut current_proxy, &mut body_lines);
            in_proxies = false;
            proxy_item_indent = None;
        }
        in_rules = false;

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
                "proxies" => {
                    has_proxies = true;
                    let after_colon = line
                        .find(':')
                        .map(|i| line[i + 1..].trim())
                        .unwrap_or("");
                    if after_colon.starts_with('[') {
                        let (inline_count, rewritten) =
                            process_inline_proxies_line(line, after_colon);
                        proxy_count = proxy_count.saturating_add(inline_count);
                        body_lines.push(rewritten);
                        continue;
                    } else if after_colon.is_empty() || after_colon.starts_with('#') {
                        in_proxies = true;
                    }
                }
                "proxy-providers" | "proxy_providers" => has_proxy_providers = true,
                "proxy-groups" | "proxy_groups" => has_proxy_groups = true,
                "rules" => {
                    let after_colon = line
                        .find(':')
                        .map(|i| line[i + 1..].trim())
                        .unwrap_or("");
                    if after_colon.starts_with('[') {
                        rule_count = rule_count.saturating_add(count_inline_seq_items(after_colon));
                    } else if after_colon.is_empty() || after_colon.starts_with('#') {
                        in_rules = true;
                    }
                }
                "mode" => {
                    let after_colon = line
                        .find(':')
                        .map(|i| line[i + 1..].trim())
                        .unwrap_or("");
                    // 重复 mode 键：只保留最后一个（与报告值一致），
                    // 避免 YAML 解析器取第一个而状态面报最后一个。
                    if let Some(prev) = mode_line_index {
                        body_lines[prev] = "# duplicate mode removed by Nexus sanitize".to_string();
                    }
                    mode_line_index = Some(body_lines.len());
                    raw_mode = Some(
                        unquote_yaml_scalar(strip_inline_comment(after_colon)).to_ascii_lowercase(),
                    );
                }
                _ => {}
            }
            body_lines.push(line.to_string());
        } else if !skipping_block {
            body_lines.push(line.to_string());
        }
    }

    if in_proxies {
        flush_proxy_item(&mut current_proxy, &mut body_lines);
    }

    // B-7：proxy-providers 会在运行期由内核主动拉取外部 YAML，绕过安全清洗与 DNS/TUN 隔离。
    if has_proxy_providers {
        return Err(
            "订阅包含 proxy-providers（运行期动态拉取外部配置会绕过安全清洗与 DNS/TUN 隔离），暂不支持导入；请导入包含完整 proxies 节点的 Clash/Mihomo YAML 订阅"
                .into(),
        );
    }

    if !has_proxies {
        return Err("订阅配置中缺少 proxies 段落，请确认导入的是 Clash/Mihomo YAML 订阅".into());
    }

    let has_rules = rule_count > 0;
    // F22：无有效 rules 时不能以 rule 模式启动（否则 clash-rs 无规则匹配会丢弃全部流量），自动回退为 global。
    let fallback_to_global = !has_rules && matches!(raw_mode.as_deref(), None | Some("") | Some("rule"));
    if let Some(idx) = mode_line_index.filter(|_| fallback_to_global) {
        body_lines[idx] = "mode: global".to_string();
    }

    let mut out = String::with_capacity(text.len() + 384);
    out.push_str("# Generated by Nexus local proxy engine (R142)\n");
    out.push_str(&format!("socks-port: {}\n", opts.socks_port));
    out.push_str("allow-lan: false\n");
    out.push_str("bind-address: \"127.0.0.1\"\n");
    if mode_line_index.is_none() {
        out.push_str(if fallback_to_global {
            "mode: global\n"
        } else {
            "mode: rule\n"
        });
    }
    out.push_str(&format!("ipv6: {}\n", if opts.allow_ipv6 { "true" } else { "false" }));
    out.push_str(&format!("external-controller: \"127.0.0.1:{}\"\n", opts.controller_port));
    out.push_str(&format!("secret: \"{}\"\n", opts.controller_secret));
    out.push_str("dns:\n  enable: false\n");
    out.push_str("tun:\n  enable: false\n");
    out.push('\n');
    for line in body_lines {
        out.push_str(&line);
        out.push('\n');
    }

    Ok(SanitizeReport {
        sanitized_yaml: out,
        stripped_keys,
        has_proxies,
        proxy_count,
        has_proxy_providers,
        has_proxy_groups,
        has_rules,
        mode: if fallback_to_global {
            "global".to_string()
        } else {
            // 如实报告订阅写明的模式（含非法值如 script），
            // 状态面据此警告 rules 不会按 rule 模式执行；未写明时注入的是 rule。
            match raw_mode.as_deref() {
                Some(mode) if !mode.is_empty() => mode.to_string(),
                _ => "rule".to_string(),
            }
        },
        rule_count,
    })
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count()
}

fn count_inline_seq_items(after_colon: &str) -> usize {
    let trimmed = strip_inline_comment(after_colon).trim();
    let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return 0;
    };
    if inner.is_empty() {
        return 0;
    }
    let mut count = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ',' if !in_single && !in_double => count = count.saturating_add(1),
            _ => {}
        }
    }
    count
}

fn is_yaml_seq_item(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix('-') {
        rest.is_empty()
            || rest.starts_with(' ')
            || rest.starts_with('\t')
            || rest.starts_with('{')
    } else {
        false
    }
}

/// 刷新单个代理节点条目；如为 `hysteria2` 且缺少 `skip-cert-verify`，自动补默认值 `false`（B-5）。
fn flush_proxy_item(current_proxy: &mut Vec<String>, out: &mut Vec<String>) {
    if current_proxy.is_empty() {
        return;
    }

    // 单行 flow mapping 形式：`- { name: ..., type: hysteria2, ... }`
    let first_trimmed = current_proxy[0].trim();
    if let Some(after_dash) = first_trimmed.strip_prefix('-') {
        let after_dash = after_dash.trim_start();
        if after_dash.starts_with('{') && after_dash.ends_with('}') {
            let rewritten = ensure_hysteria2_skip_cert_verify_flow(&current_proxy[0]);
            current_proxy[0] = rewritten;
            out.append(current_proxy);
            return;
        }
    }

    // 多行 block mapping 形式
    let mut is_hysteria2 = false;
    let mut has_skip_cert_verify = false;
    let mut field_indent: Option<usize> = None;
    let base_indent = leading_spaces(&current_proxy[0]);

    for (idx, line) in current_proxy.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let content = if idx == 0 {
            trimmed.strip_prefix('-').unwrap_or(trimmed).trim_start()
        } else {
            trimmed
        };
        if let Some((k, v)) = split_yaml_kv(content) {
            let key_lower = unquote_yaml_scalar(k).to_ascii_lowercase();
            if idx > 0 && field_indent.is_none() {
                field_indent = Some(leading_spaces(line));
            }
            if key_lower == "type" {
                let val_lower = unquote_yaml_scalar(strip_inline_comment(v)).to_ascii_lowercase();
                if val_lower == "hysteria2" {
                    is_hysteria2 = true;
                }
                if idx > 0 {
                    field_indent = Some(leading_spaces(line));
                }
            } else if key_lower == "skip-cert-verify" || key_lower == "skip_cert_verify" {
                has_skip_cert_verify = true;
            }
        }
    }

    if is_hysteria2 && !has_skip_cert_verify {
        let indent = field_indent.unwrap_or(base_indent + 2);
        // 插在尾部空行/注释之前，保持 YAML 格式整洁。
        let insert_pos = current_proxy
            .iter()
            .rposition(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .map(|p| p + 1)
            .unwrap_or(current_proxy.len());
        current_proxy.insert(
            insert_pos,
            format!("{}skip-cert-verify: false", " ".repeat(indent)),
        );
    }

    out.append(current_proxy);
}

fn process_inline_proxies_line(line: &str, after_colon: &str) -> (usize, String) {
    let trimmed = after_colon.trim();
    if trimmed == "[]" || trimmed.starts_with("[] ") || trimmed.starts_with("[]#") {
        return (0, line.to_string());
    }
    // 统计 flow sequence 内顶层 `{...}` 对象数量，并对 hysteria2 对象补默认值。
    let mut count = 0usize;
    let mut result = String::with_capacity(line.len() + 32);
    let chars = line.char_indices().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut brace_depth = 0usize;
    let mut obj_start: Option<usize> = None;
    let mut last_copied = 0usize;

    for (idx, ch) in chars {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        if ch == '{' {
            if brace_depth == 0 {
                obj_start = Some(idx);
            }
            brace_depth += 1;
        } else if ch == '}' && brace_depth > 0 {
            brace_depth -= 1;
            if brace_depth == 0 {
                if let Some(start) = obj_start.take() {
                    count = count.saturating_add(1);
                    result.push_str(&line[last_copied..start]);
                    let obj = &line[start..=idx];
                    result.push_str(&ensure_hysteria2_skip_cert_verify_flow(obj));
                    last_copied = idx + 1;
                }
            }
        }
    }
    result.push_str(&line[last_copied..]);
    (count, result)
}

fn ensure_hysteria2_skip_cert_verify_flow(fragment: &str) -> String {
    let lower = fragment.to_ascii_lowercase();
    let is_hy2 = lower.contains("type: hysteria2")
        || lower.contains("type: \"hysteria2\"")
        || lower.contains("type: 'hysteria2'")
        || lower.contains("\"type\": \"hysteria2\"")
        || lower.contains("\"type\":\"hysteria2\"");
    if !is_hy2 || lower.contains("skip-cert-verify") || lower.contains("skip_cert_verify") {
        return fragment.to_string();
    }
    if let Some(close_idx) = fragment.rfind('}') {
        let before = fragment[..close_idx].trim_end();
        let sep = if before.ends_with('{') || before.ends_with(',') {
            " "
        } else {
            ", "
        };
        let pad = if fragment[..close_idx].ends_with(' ') { " " } else { "" };
        format!("{before}{sep}skip-cert-verify: false{pad}{}", &fragment[close_idx..])
    } else {
        fragment.to_string()
    }
}

fn split_yaml_kv(s: &str) -> Option<(&str, &str)> {
    let colon = s.find(':')?;
    let after = &s[colon + 1..];
    if !after.is_empty() && !after.starts_with(' ') && !after.starts_with('\t') {
        return None;
    }
    Some((s[..colon].trim(), after.trim()))
}

fn strip_inline_comment(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return trimmed;
    }
    match trimmed.find(" #") {
        Some(idx) => trimmed[..idx].trim(),
        None => trimmed,
    }
}

fn unquote_yaml_scalar(s: &str) -> &str {
    let raw = s.trim();
    raw.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(raw)
        .trim()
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

/// 脱敏订阅地址：移除 userinfo、query（通常含 token/订阅密钥）与 fragment；
/// 对私网/回环 IP 与 localhost 额外打码（C-5），公网域名仅保留可识别主机名；路径也可能包含订阅密钥。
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
    let safe_host_port = if is_private_or_loopback_host(host_port) {
        "<private-host>"
    } else {
        host_port
    };
    let had_query = rest.contains('?');
    let safe_path = if path.is_empty() || path == "/" { path } else { "/<redacted>" };
    if had_query {
        format!("{scheme}://{safe_host_port}{safe_path}?<redacted>")
    } else {
        format!("{scheme}://{safe_host_port}{safe_path}")
    }
}

fn is_private_or_loopback_host(host_port: &str) -> bool {
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
        Err(_) => false,
    }
}
