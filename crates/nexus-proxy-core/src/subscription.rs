//! 纯逻辑 Clash / Mihomo 订阅 YAML 解析器（`proxies:` 与 `proxy-groups:`，R406 / R407）。
//!
//! 严格满足 `nexus-proxy-core` PURE 约束：零 `unsafe`、零 I/O、零时钟、零外部 YAML 依赖。
//! - 同时支持块级 YAML 与单行/多行流式 `{ ... }` / `[ ... ]` 映射与列表；
//! - 完整保留 `skip-cert-verify: true` 为 `allow_insecure_tls: true`，由运行时严格 fail-closed 拦截；
//! - `Debug` 输出对所有敏感凭据（`password`/`uuid`/`obfs_password`/`reality_public_key`/`short_id`/`username`）
//!   强制脱敏为 `"[redacted]"`。

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::rules::{ProxyGroupKind, ProxyGroupSpec};

const MAX_YAML_DEPTH: usize = 8;

/// 解析后的单条代理节点定义（纯数据，地址保留为字符串由运行时解析）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedProxyNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub udp: bool,
    pub config: ParsedProxyConfig,
}

impl ParsedProxyNode {
    pub fn protocol_tag(&self) -> &'static str {
        match &self.config {
            ParsedProxyConfig::Trojan { .. } => "trojan",
            ParsedProxyConfig::Hysteria2 { .. } => "hysteria2",
            ParsedProxyConfig::AnyTls { .. } => "anytls",
            ParsedProxyConfig::Vless { .. } => "vless",
            ParsedProxyConfig::Shadowsocks2022 { .. } => "ss2022",
            ParsedProxyConfig::ShadowsocksLegacy { .. } => "ss-legacy",
            ParsedProxyConfig::Socks5 { .. } => "socks5",
            ParsedProxyConfig::Http { .. } => "http",
        }
    }

    pub fn allow_insecure_tls(&self) -> bool {
        match &self.config {
            ParsedProxyConfig::Trojan {
                allow_insecure_tls, ..
            }
            | ParsedProxyConfig::Hysteria2 {
                allow_insecure_tls, ..
            }
            | ParsedProxyConfig::AnyTls {
                allow_insecure_tls, ..
            }
            | ParsedProxyConfig::Vless {
                allow_insecure_tls, ..
            }
            | ParsedProxyConfig::Socks5 {
                allow_insecure_tls, ..
            }
            | ParsedProxyConfig::Http {
                allow_insecure_tls, ..
            } => *allow_insecure_tls,
            ParsedProxyConfig::Shadowsocks2022 { .. }
            | ParsedProxyConfig::ShadowsocksLegacy { .. } => false,
        }
    }

    pub fn effective_sni(&self) -> &str {
        let sni = match &self.config {
            ParsedProxyConfig::Trojan { sni, .. }
            | ParsedProxyConfig::Hysteria2 { sni, .. }
            | ParsedProxyConfig::AnyTls { sni, .. }
            | ParsedProxyConfig::Vless { sni, .. }
            | ParsedProxyConfig::Http { sni, .. } => sni.as_deref(),
            ParsedProxyConfig::Shadowsocks2022 { .. }
            | ParsedProxyConfig::ShadowsocksLegacy { .. }
            | ParsedProxyConfig::Socks5 { .. } => None,
        };
        match sni {
            Some(s) if !s.trim().is_empty() => s.trim(),
            _ => self.server.as_str(),
        }
    }
}

impl fmt::Debug for ParsedProxyNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedProxyNode")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("udp", &self.udp)
            .field("config", &self.config)
            .finish()
    }
}

/// 各代理协议配置详情（手工 `Debug` 对所有凭据字段强制脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedProxyConfig {
    Trojan {
        password: String,
        sni: Option<String>,
        alpn: Vec<String>,
        allow_insecure_tls: bool,
        fingerprint: Option<String>,
        network: Option<String>,
    },
    Hysteria2 {
        password: String,
        sni: Option<String>,
        alpn: Vec<String>,
        allow_insecure_tls: bool,
        obfs: Option<String>,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        fingerprint: Option<String>,
        ports: Option<String>,
    },
    AnyTls {
        password: String,
        sni: Option<String>,
        alpn: Vec<String>,
        allow_insecure_tls: bool,
        fingerprint: Option<String>,
        idle_session_check_interval: Option<u32>,
        idle_session_timeout: Option<u32>,
        min_idle_session: Option<u32>,
    },
    Vless {
        uuid: String,
        tls: bool,
        sni: Option<String>,
        flow: Option<String>,
        alpn: Vec<String>,
        allow_insecure_tls: bool,
        client_fingerprint: Option<String>,
        reality_public_key: Option<String>,
        short_id: Option<String>,
        network: Option<String>,
    },
    Shadowsocks2022 {
        cipher: String,
        password: String,
    },
    ShadowsocksLegacy {
        cipher: String,
        password: String,
    },
    Socks5 {
        username: Option<String>,
        password: Option<String>,
        tls: bool,
        allow_insecure_tls: bool,
    },
    Http {
        username: Option<String>,
        password: Option<String>,
        tls: bool,
        sni: Option<String>,
        allow_insecure_tls: bool,
    },
}

fn redacted_opt<T>(opt: &Option<T>) -> &'static str {
    if opt.is_some() {
        "Some([redacted])"
    } else {
        "None"
    }
}

impl fmt::Debug for ParsedProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trojan {
                sni,
                alpn,
                allow_insecure_tls,
                fingerprint,
                network,
                ..
            } => f
                .debug_struct("Trojan")
                .field("password", &"[redacted]")
                .field("sni", sni)
                .field("alpn", alpn)
                .field("allow_insecure_tls", allow_insecure_tls)
                .field("fingerprint", fingerprint)
                .field("network", network)
                .finish(),
            Self::Hysteria2 {
                sni,
                alpn,
                allow_insecure_tls,
                obfs,
                obfs_password,
                up_mbps,
                down_mbps,
                fingerprint,
                ports,
                ..
            } => f
                .debug_struct("Hysteria2")
                .field("password", &"[redacted]")
                .field("sni", sni)
                .field("alpn", alpn)
                .field("allow_insecure_tls", allow_insecure_tls)
                .field("obfs", obfs)
                .field("obfs_password", &redacted_opt(obfs_password))
                .field("up_mbps", up_mbps)
                .field("down_mbps", down_mbps)
                .field("fingerprint", fingerprint)
                .field("ports", ports)
                .finish(),
            Self::AnyTls {
                sni,
                alpn,
                allow_insecure_tls,
                fingerprint,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
                ..
            } => f
                .debug_struct("AnyTls")
                .field("password", &"[redacted]")
                .field("sni", sni)
                .field("alpn", alpn)
                .field("allow_insecure_tls", allow_insecure_tls)
                .field("fingerprint", fingerprint)
                .field("idle_session_check_interval", idle_session_check_interval)
                .field("idle_session_timeout", idle_session_timeout)
                .field("min_idle_session", min_idle_session)
                .finish(),
            Self::Vless {
                tls,
                sni,
                flow,
                alpn,
                allow_insecure_tls,
                client_fingerprint,
                reality_public_key,
                short_id,
                network,
                ..
            } => f
                .debug_struct("Vless")
                .field("uuid", &"[redacted]")
                .field("tls", tls)
                .field("sni", sni)
                .field("flow", flow)
                .field("alpn", alpn)
                .field("allow_insecure_tls", allow_insecure_tls)
                .field("client_fingerprint", client_fingerprint)
                .field("reality_public_key", &redacted_opt(reality_public_key))
                .field("short_id", &redacted_opt(short_id))
                .field("network", network)
                .finish(),
            Self::Shadowsocks2022 { cipher, .. } => f
                .debug_struct("Shadowsocks2022")
                .field("cipher", cipher)
                .field("password", &"[redacted]")
                .finish(),
            Self::ShadowsocksLegacy { cipher, .. } => f
                .debug_struct("ShadowsocksLegacy")
                .field("cipher", cipher)
                .field("password", &"[redacted]")
                .finish(),
            Self::Socks5 {
                username,
                password,
                tls,
                allow_insecure_tls,
            } => f
                .debug_struct("Socks5")
                .field("username", &redacted_opt(username))
                .field("password", &redacted_opt(password))
                .field("tls", tls)
                .field("allow_insecure_tls", allow_insecure_tls)
                .finish(),
            Self::Http {
                username,
                password,
                tls,
                sni,
                allow_insecure_tls,
            } => f
                .debug_struct("Http")
                .field("username", &redacted_opt(username))
                .field("password", &redacted_opt(password))
                .field("tls", tls)
                .field("sni", sni)
                .field("allow_insecure_tls", allow_insecure_tls)
                .finish(),
        }
    }
}

/// 解析后的策略组配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedProxyGroup {
    pub name: String,
    pub kind: ProxyGroupKind,
    pub proxies: Vec<String>,
}

impl ParsedProxyGroup {
    pub fn into_spec(self) -> ProxyGroupSpec {
        ProxyGroupSpec {
            name: self.name,
            kind: self.kind,
            members: self.proxies,
        }
    }
}

/// 跳过项记录（绝不包含原始 YAML 片段或凭据，仅记录索引、协议标签与结构性原因）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub index: usize,
    pub protocol: Option<String>,
    pub reason: String,
}

/// 订阅解析结果。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ParsedSubscription {
    pub proxies: Vec<ParsedProxyNode>,
    pub proxy_groups: Vec<ParsedProxyGroup>,
    pub skipped_proxies: Vec<SkippedEntry>,
    pub skipped_groups: Vec<SkippedEntry>,
}

#[derive(Debug, Clone)]
enum YamlValue {
    Scalar(String),
    List(Vec<YamlValue>),
    Map(BTreeMap<String, YamlValue>),
}

impl YamlValue {
    fn as_scalar(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, YamlValue>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    fn as_string_list(&self) -> Vec<String> {
        match self {
            Self::List(items) => items
                .iter()
                .filter_map(|v| v.as_scalar().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            Self::Scalar(s) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopSection {
    Other,
    Proxies,
    ProxyGroups,
}

/// 解析 Clash / Mihomo YAML 文本中的 `proxies:` 与 `proxy-groups:` 段。
pub fn parse_clash_subscription(yaml: &str) -> ParsedSubscription {
    let text = yaml.strip_prefix('\u{feff}').unwrap_or(yaml);
    let mut section = TopSection::Other;
    let mut proxy_blocks: Vec<Vec<&str>> = Vec::new();
    let mut group_blocks: Vec<Vec<&str>> = Vec::new();
    let mut current_item: Option<(TopSection, usize, Vec<&str>)> = None;

    fn flush_item<'a>(
        cur: &mut Option<(TopSection, usize, Vec<&'a str>)>,
        proxies: &mut Vec<Vec<&'a str>>,
        groups: &mut Vec<Vec<&'a str>>,
    ) {
        if let Some((sec, _, lines)) = cur.take() {
            match sec {
                TopSection::Proxies => proxies.push(lines),
                TopSection::ProxyGroups => groups.push(lines),
                TopSection::Other => {}
            }
        }
    }

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 && !trimmed.starts_with('-') {
            flush_item(&mut current_item, &mut proxy_blocks, &mut group_blocks);
            section = detect_top_section(trimmed);
            continue;
        }

        if section == TopSection::Other {
            continue;
        }

        let is_list_marker = trimmed == "-" || trimmed.starts_with("- ");
        if let Some((cur_sec, item_indent, ref mut lines)) = current_item {
            if is_list_marker && indent <= item_indent {
                let _ = cur_sec;
                flush_item(&mut current_item, &mut proxy_blocks, &mut group_blocks);
                current_item = Some((section, indent, vec![line]));
            } else {
                lines.push(line);
            }
        } else if is_list_marker {
            current_item = Some((section, indent, vec![line]));
        }
    }
    flush_item(&mut current_item, &mut proxy_blocks, &mut group_blocks);

    let mut result = ParsedSubscription::default();

    for (idx, block) in proxy_blocks.iter().enumerate() {
        match parse_yaml_item(block) {
            Ok(map) => match build_proxy_node(&map) {
                Ok(node) => result.proxies.push(node),
                Err((proto, reason)) => result.skipped_proxies.push(SkippedEntry {
                    index: idx,
                    protocol: proto,
                    reason: reason.to_string(),
                }),
            },
            Err(reason) => result.skipped_proxies.push(SkippedEntry {
                index: idx,
                protocol: None,
                reason: reason.to_string(),
            }),
        }
    }

    for (idx, block) in group_blocks.iter().enumerate() {
        match parse_yaml_item(block) {
            Ok(map) => match build_proxy_group(&map) {
                Ok(group) => result.proxy_groups.push(group),
                Err(reason) => result.skipped_groups.push(SkippedEntry {
                    index: idx,
                    protocol: None,
                    reason: reason.to_string(),
                }),
            },
            Err(reason) => result.skipped_groups.push(SkippedEntry {
                index: idx,
                protocol: None,
                reason: reason.to_string(),
            }),
        }
    }

    result
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn detect_top_section(trimmed: &str) -> TopSection {
    let clean = strip_inline_comment(trimmed).trim();
    if let Some((key, rest)) = split_key_val(clean) {
        let k = unquote_scalar(key).to_ascii_lowercase();
        let rest_trim = rest.trim();
        if rest_trim == "[]" {
            return TopSection::Other;
        }
        return match k.as_str() {
            "proxies" => TopSection::Proxies,
            "proxy-groups" => TopSection::ProxyGroups,
            _ => TopSection::Other,
        };
    }
    TopSection::Other
}

fn parse_yaml_item(lines: &[&str]) -> Result<BTreeMap<String, YamlValue>, &'static str> {
    if lines.is_empty() {
        return Err("empty yaml item");
    }
    let first = lines[0];
    let first_indent = leading_spaces(first);
    let after_dash = first[first_indent..]
        .strip_prefix('-')
        .ok_or("missing list marker")?;
    let first_rest = after_dash.trim();

    if first_rest.starts_with('{') {
        let mut combined = String::from(first_rest);
        for &l in &lines[1..] {
            combined.push(' ');
            combined.push_str(strip_inline_comment(l).trim());
        }
        let mut parser = FlowParser::new(&combined);
        let map = parser.parse_flow_map(0)?;
        parser.skip_ws();
        if !parser.is_eof() {
            let rem = parser.remaining().trim();
            if !rem.is_empty() && !rem.starts_with('#') {
                return Err("trailing characters after flow map");
            }
        }
        return Ok(map);
    }

    // Build normalized lines: the first line after `- ` becomes a normal indented field line.
    let mut normalized: Vec<(usize, &str)> = Vec::with_capacity(lines.len());
    if !first_rest.is_empty() {
        let content_offset =
            first_indent + 1 + after_dash.bytes().take_while(|&b| b == b' ').count();
        normalized.push((content_offset, first_rest));
    }
    for &l in &lines[1..] {
        let ind = leading_spaces(l);
        let t = l[ind..].trim();
        if !t.is_empty() && !t.starts_with('#') {
            normalized.push((ind, t));
        }
    }
    if normalized.is_empty() {
        return Err("empty yaml mapping");
    }
    let base_indent = normalized[0].0;
    parse_block_map(&normalized, base_indent, 0)
}

fn parse_block_map(
    lines: &[(usize, &str)],
    base_indent: usize,
    depth: usize,
) -> Result<BTreeMap<String, YamlValue>, &'static str> {
    if depth > MAX_YAML_DEPTH {
        return Err("yaml nesting depth exceeded");
    }
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < lines.len() {
        let (ind, content) = lines[i];
        if ind < base_indent {
            break;
        }
        if ind > base_indent {
            return Err("unexpected indentation in block mapping");
        }
        let clean = strip_inline_comment(content).trim();
        if clean.is_empty() {
            i += 1;
            continue;
        }
        let Some((raw_key, raw_val)) = split_key_val(clean) else {
            return Err("expected key-value pair in block mapping");
        };
        let key = unquote_scalar(raw_key).to_ascii_lowercase();
        let val_trim = raw_val.trim();
        i += 1;

        let value = if val_trim.is_empty() {
            let child_start = i;
            while i < lines.len() && lines[i].0 > base_indent {
                i += 1;
            }
            let children = &lines[child_start..i];
            if children.is_empty() {
                YamlValue::Scalar(String::new())
            } else if children[0].1 == "-" || children[0].1.starts_with("- ") {
                parse_block_list(children, children[0].0, depth + 1)?
            } else {
                YamlValue::Map(parse_block_map(children, children[0].0, depth + 1)?)
            }
        } else if val_trim.starts_with('{') {
            let mut combined = String::from(val_trim);
            while !flow_balanced(&combined, '{', '}') && i < lines.len() && lines[i].0 > base_indent
            {
                combined.push(' ');
                combined.push_str(strip_inline_comment(lines[i].1).trim());
                i += 1;
            }
            let mut parser = FlowParser::new(&combined);
            YamlValue::Map(parser.parse_flow_map(depth + 1)?)
        } else if val_trim.starts_with('[') {
            let mut combined = String::from(val_trim);
            while !flow_balanced(&combined, '[', ']') && i < lines.len() && lines[i].0 > base_indent
            {
                combined.push(' ');
                combined.push_str(strip_inline_comment(lines[i].1).trim());
                i += 1;
            }
            let mut parser = FlowParser::new(&combined);
            YamlValue::List(parser.parse_flow_list(depth + 1)?)
        } else {
            YamlValue::Scalar(unquote_scalar(val_trim))
        };

        map.insert(key, value);
    }
    Ok(map)
}

fn parse_block_list(
    lines: &[(usize, &str)],
    base_indent: usize,
    depth: usize,
) -> Result<YamlValue, &'static str> {
    if depth > MAX_YAML_DEPTH {
        return Err("yaml nesting depth exceeded");
    }
    let mut items = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let (ind, content) = lines[i];
        if ind < base_indent {
            break;
        }
        let Some(after) = content.strip_prefix('-') else {
            return Err("expected list item");
        };
        let rest = strip_inline_comment(after).trim();
        i += 1;
        if rest.starts_with('{') {
            let mut parser = FlowParser::new(rest);
            items.push(YamlValue::Map(parser.parse_flow_map(depth + 1)?));
        } else if rest.starts_with('[') {
            let mut parser = FlowParser::new(rest);
            items.push(YamlValue::List(parser.parse_flow_list(depth + 1)?));
        } else if !rest.is_empty() {
            items.push(YamlValue::Scalar(unquote_scalar(rest)));
        } else {
            let child_start = i;
            while i < lines.len() && lines[i].0 > base_indent {
                i += 1;
            }
            let children = &lines[child_start..i];
            if !children.is_empty() {
                items.push(YamlValue::Map(parse_block_map(
                    children,
                    children[0].0,
                    depth + 1,
                )?));
            }
        }
    }
    Ok(YamlValue::List(items))
}

fn flow_balanced(s: &str, open: char, close: char) -> bool {
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth <= 0 {
                return true;
            }
        }
    }
    false
}

fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' && (idx == 0 || bytes[idx - 1] == b' ' || bytes[idx - 1] == b'\t') {
            return &s[..idx];
        }
    }
    s
}

fn split_key_val(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }
        if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b':' {
            let next = bytes.get(idx + 1).copied();
            if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                return Some((s[..idx].trim(), s[idx + 1..].trim()));
            }
        }
    }
    None
}

fn unquote_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return unescape_double_quoted(&s[1..s.len() - 1]);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    s.to_string()
}

fn unescape_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

struct FlowParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> FlowParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn parse_flow_map(
        &mut self,
        depth: usize,
    ) -> Result<BTreeMap<String, YamlValue>, &'static str> {
        if depth > MAX_YAML_DEPTH {
            return Err("yaml nesting depth exceeded");
        }
        self.skip_ws();
        if self.bump() != Some('{') {
            return Err("expected '{'");
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some('}') {
                self.bump();
                break;
            }
            if self.is_eof() {
                return Err("unterminated flow map");
            }
            let key = self.parse_flow_key()?.to_ascii_lowercase();
            self.skip_ws();
            if self.bump() != Some(':') {
                return Err("expected ':' in flow map");
            }
            self.skip_ws();
            let val = self.parse_flow_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some('}') => {
                    self.bump();
                    break;
                }
                _ => return Err("expected ',' or '}' in flow map"),
            }
        }
        Ok(map)
    }

    fn parse_flow_list(&mut self, depth: usize) -> Result<Vec<YamlValue>, &'static str> {
        if depth > MAX_YAML_DEPTH {
            return Err("yaml nesting depth exceeded");
        }
        self.skip_ws();
        if self.bump() != Some('[') {
            return Err("expected '['");
        }
        let mut list = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(']') {
                self.bump();
                break;
            }
            if self.is_eof() {
                return Err("unterminated flow list");
            }
            let val = self.parse_flow_value(depth + 1)?;
            list.push(val);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    break;
                }
                _ => return Err("expected ',' or ']' in flow list"),
            }
        }
        Ok(list)
    }

    fn parse_flow_value(&mut self, depth: usize) -> Result<YamlValue, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some('{') => Ok(YamlValue::Map(self.parse_flow_map(depth)?)),
            Some('[') => Ok(YamlValue::List(self.parse_flow_list(depth)?)),
            Some('"') => Ok(YamlValue::Scalar(self.parse_double_quoted()?)),
            Some('\'') => Ok(YamlValue::Scalar(self.parse_single_quoted()?)),
            _ => {
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if matches!(ch, ',' | '}' | ']') {
                        break;
                    }
                    self.bump();
                }
                Ok(YamlValue::Scalar(
                    self.src[start..self.pos].trim().to_string(),
                ))
            }
        }
    }

    fn parse_flow_key(&mut self) -> Result<String, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some('"') => self.parse_double_quoted(),
            Some('\'') => self.parse_single_quoted(),
            _ => {
                let start = self.pos;
                while let Some(ch) = self.peek() {
                    if matches!(ch, ':' | ',' | '}' | ']') {
                        break;
                    }
                    self.bump();
                }
                let key = self.src[start..self.pos].trim();
                if key.is_empty() {
                    return Err("empty flow map key");
                }
                Ok(key.to_string())
            }
        }
    }

    fn parse_double_quoted(&mut self) -> Result<String, &'static str> {
        if self.bump() != Some('"') {
            return Err("expected '\"'");
        }
        let start = self.pos;
        let mut escaped = false;
        while let Some(ch) = self.bump() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                let end = self.pos - 1;
                return Ok(unescape_double_quoted(&self.src[start..end]));
            }
        }
        Err("unterminated double-quoted string")
    }

    fn parse_single_quoted(&mut self) -> Result<String, &'static str> {
        if self.bump() != Some('\'') {
            return Err("expected '\\''");
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\'' {
                if self.peek() == Some('\'') {
                    self.bump();
                    out.push('\'');
                } else {
                    return Ok(out);
                }
            } else {
                out.push(ch);
            }
        }
        Err("unterminated single-quoted string")
    }
}

fn get_str<'a>(map: &'a BTreeMap<String, YamlValue>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(YamlValue::as_scalar)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn get_opt_string(map: &BTreeMap<String, YamlValue>, key: &str) -> Option<String> {
    get_str(map, key).map(str::to_string)
}

fn get_sni(map: &BTreeMap<String, YamlValue>) -> Option<String> {
    get_opt_string(map, "sni").or_else(|| get_opt_string(map, "servername"))
}

fn get_bool(map: &BTreeMap<String, YamlValue>, key: &str, default: bool) -> bool {
    match get_str(map, key) {
        Some(v) if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes") => true,
        Some(v) if v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("no") => false,
        _ => default,
    }
}

fn get_u32(map: &BTreeMap<String, YamlValue>, key: &str) -> Option<u32> {
    get_str(map, key)?.parse::<u32>().ok()
}

fn parse_bandwidth_mbps(raw: &str) -> Option<u32> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if let Some(num) = lower.strip_suffix("gbps") {
        return num
            .trim()
            .parse::<u32>()
            .ok()
            .map(|v| v.saturating_mul(1000));
    }
    if let Some(num) = lower.strip_suffix("mbps") {
        return num.trim().parse::<u32>().ok();
    }
    if let Some(num) = lower.strip_suffix("kbps") {
        return num.trim().parse::<u32>().ok().map(|v| (v / 1000).max(1));
    }
    lower.parse::<u32>().ok()
}

fn get_alpn(map: &BTreeMap<String, YamlValue>) -> Vec<String> {
    map.get("alpn")
        .map(YamlValue::as_string_list)
        .unwrap_or_default()
}

fn parse_port(map: &BTreeMap<String, YamlValue>) -> Result<u16, &'static str> {
    let raw = get_str(map, "port").ok_or("missing port")?;
    let port: u16 = raw.parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("port must be non-zero");
    }
    Ok(port)
}

fn build_proxy_node(
    map: &BTreeMap<String, YamlValue>,
) -> Result<ParsedProxyNode, (Option<String>, &'static str)> {
    let raw_type = get_str(map, "type").map(|s| s.to_ascii_lowercase());
    let Some(proto) = raw_type.as_deref() else {
        return Err((None, "missing proxy type"));
    };
    let name =
        get_opt_string(map, "name").ok_or_else(|| (raw_type.clone(), "missing proxy name"))?;
    let server =
        get_opt_string(map, "server").ok_or_else(|| (raw_type.clone(), "missing proxy server"))?;
    let port = parse_port(map).map_err(|r| (raw_type.clone(), r))?;
    let udp = get_bool(map, "udp", false);
    let allow_insecure_tls = get_bool(map, "skip-cert-verify", false);

    let config = match proto {
        "trojan" => {
            let password = get_opt_string(map, "password")
                .ok_or_else(|| (raw_type.clone(), "missing trojan password"))?;
            ParsedProxyConfig::Trojan {
                password,
                sni: get_sni(map),
                alpn: get_alpn(map),
                allow_insecure_tls,
                fingerprint: get_opt_string(map, "fingerprint")
                    .or_else(|| get_opt_string(map, "client-fingerprint")),
                network: get_opt_string(map, "network"),
            }
        }
        "hysteria2" | "hy2" => {
            let password = get_opt_string(map, "password")
                .or_else(|| get_opt_string(map, "auth"))
                .ok_or_else(|| (raw_type.clone(), "missing hysteria2 password"))?;
            ParsedProxyConfig::Hysteria2 {
                password,
                sni: get_sni(map),
                alpn: get_alpn(map),
                allow_insecure_tls,
                obfs: get_opt_string(map, "obfs"),
                obfs_password: get_opt_string(map, "obfs-password"),
                up_mbps: get_str(map, "up").and_then(parse_bandwidth_mbps),
                down_mbps: get_str(map, "down").and_then(parse_bandwidth_mbps),
                fingerprint: get_opt_string(map, "fingerprint"),
                ports: get_opt_string(map, "ports"),
            }
        }
        "anytls" => {
            let password = get_opt_string(map, "password")
                .ok_or_else(|| (raw_type.clone(), "missing anytls password"))?;
            ParsedProxyConfig::AnyTls {
                password,
                sni: get_sni(map),
                alpn: get_alpn(map),
                allow_insecure_tls,
                fingerprint: get_opt_string(map, "fingerprint")
                    .or_else(|| get_opt_string(map, "client-fingerprint")),
                idle_session_check_interval: get_u32(map, "idle-session-check-interval"),
                idle_session_timeout: get_u32(map, "idle-session-timeout"),
                min_idle_session: get_u32(map, "min-idle-session"),
            }
        }
        "vless" => {
            let uuid = get_opt_string(map, "uuid")
                .ok_or_else(|| (raw_type.clone(), "missing vless uuid"))?;
            let reality_opts = map.get("reality-opts").and_then(YamlValue::as_map);
            let reality_public_key = reality_opts.and_then(|m| get_opt_string(m, "public-key"));
            let short_id = reality_opts.and_then(|m| get_opt_string(m, "short-id"));
            let tls = get_bool(map, "tls", reality_public_key.is_some());
            ParsedProxyConfig::Vless {
                uuid,
                tls,
                sni: get_sni(map),
                flow: get_opt_string(map, "flow"),
                alpn: get_alpn(map),
                allow_insecure_tls,
                client_fingerprint: get_opt_string(map, "client-fingerprint")
                    .or_else(|| get_opt_string(map, "fingerprint")),
                reality_public_key,
                short_id,
                network: get_opt_string(map, "network"),
            }
        }
        "ss" | "shadowsocks" => {
            let cipher = get_opt_string(map, "cipher")
                .ok_or_else(|| (raw_type.clone(), "missing shadowsocks cipher"))?;
            let password = get_opt_string(map, "password")
                .ok_or_else(|| (raw_type.clone(), "missing shadowsocks password"))?;
            if cipher.to_ascii_lowercase().starts_with("2022-blake3-") {
                ParsedProxyConfig::Shadowsocks2022 { cipher, password }
            } else {
                ParsedProxyConfig::ShadowsocksLegacy { cipher, password }
            }
        }
        "socks5" => ParsedProxyConfig::Socks5 {
            username: get_opt_string(map, "username"),
            password: get_opt_string(map, "password"),
            tls: get_bool(map, "tls", false),
            allow_insecure_tls,
        },
        "http" => ParsedProxyConfig::Http {
            username: get_opt_string(map, "username"),
            password: get_opt_string(map, "password"),
            tls: get_bool(map, "tls", false),
            sni: get_sni(map),
            allow_insecure_tls,
        },
        _ => return Err((raw_type, "unsupported proxy type")),
    };

    Ok(ParsedProxyNode {
        name,
        server,
        port,
        udp,
        config,
    })
}

fn build_proxy_group(map: &BTreeMap<String, YamlValue>) -> Result<ParsedProxyGroup, &'static str> {
    let name = get_opt_string(map, "name").ok_or("missing proxy-group name")?;
    let gtype = get_str(map, "type")
        .ok_or("missing proxy-group type")?
        .to_ascii_lowercase();
    let proxies = map
        .get("proxies")
        .map(YamlValue::as_string_list)
        .unwrap_or_default();
    if proxies.is_empty() {
        return Err("empty proxy-group members");
    }
    let url = get_opt_string(map, "url").unwrap_or_default();
    let interval_secs = get_u32(map, "interval").unwrap_or(300);
    let kind = match gtype.as_str() {
        "select" => ProxyGroupKind::Select,
        "url-test" => ProxyGroupKind::UrlTest { url, interval_secs },
        "fallback" => ProxyGroupKind::Fallback { url, interval_secs },
        "load-balance" => {
            if get_str(map, "strategy").is_some_and(|s| s.eq_ignore_ascii_case("round-robin")) {
                ProxyGroupKind::LoadBalanceRoundRobin
            } else {
                ProxyGroupKind::LoadBalanceConsistentHash
            }
        }
        "relay" => ProxyGroupKind::RelayChain,
        _ => return Err("unsupported proxy-group type"),
    };
    Ok(ParsedProxyGroup {
        name,
        kind,
        proxies,
    })
}
