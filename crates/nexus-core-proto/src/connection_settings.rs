//! Android 连接设置（R298）：中继/碰头候选池的纯逻辑 schema 与校验。
//!
//! 同一份 JSON 由 Android `ConnectionSettings` 写入 `nexus_connection`/备份 payload，
//! Rust 核心在启动与恢复时复核；不信任 Java 已校验，也不静默修复非法输入。

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

pub const PREFS_KEY_VERSION: u32 = 1;
pub const MAX_CANDIDATES: usize = 32;
pub const DEFAULT_RELAY: &str = "https://signal.bewith.link";
pub const DEFAULT_RENDEZVOUS_1: &str = "https://signal.bewith.link/pkarr";
pub const DEFAULT_RENDEZVOUS_2: &str = "http://124.221.50.187:3341/pkarr";

const RENDEZVOUS_FIXED: &str = "碰头服务地址需要 http:// 或 https://、有效主机和 /pkarr 路径";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConnectionSettings {
    pub version: u32,
    pub seeded: bool,
    pub relay_candidates: Vec<String>,
    pub relay_public_fallback: bool,
    pub rendezvous_candidates: Vec<String>,
    pub rendezvous_public_fallback: bool,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        Self {
            version: PREFS_KEY_VERSION,
            seeded: true,
            relay_candidates: vec![DEFAULT_RELAY.to_string()],
            // R291：新装中继默认允许公共中继后备；碰头公共后备仍默认关闭（用户可关/开）。
            relay_public_fallback: true,
            rendezvous_candidates: vec![
                DEFAULT_RENDEZVOUS_1.to_string(),
                DEFAULT_RENDEZVOUS_2.to_string(),
            ],
            rendezvous_public_fallback: false,
        }
    }
}

impl ConnectionSettings {
    pub fn public_fallback_only() -> Self {
        Self {
            version: PREFS_KEY_VERSION,
            seeded: true,
            relay_candidates: Vec::new(),
            relay_public_fallback: true,
            rendezvous_candidates: Vec::new(),
            rendezvous_public_fallback: true,
        }
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let mut settings: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        // 规范化（不静默去重）：读取时规范化后重复按损坏拒绝。
        settings.relay_candidates = normalize_list(&settings.relay_candidates, false)?;
        settings.rendezvous_candidates = normalize_list(&settings.rendezvous_candidates, true)?;
        Ok(settings)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("连接设置总能编码")
    }

    pub fn effective_relays(&self) -> Vec<String> {
        let mut out = self.relay_candidates.clone();
        if self.relay_public_fallback {
            out.push("default".to_string());
        }
        if out.is_empty() {
            out.push("disabled".to_string());
        }
        out
    }

    pub fn effective_rendezvous(&self) -> Vec<String> {
        let mut out = self.rendezvous_candidates.clone();
        if self.rendezvous_public_fallback {
            out.push("default".to_string());
        }
        if out.is_empty() {
            out.push("disabled".to_string());
        }
        out
    }
}

fn normalize_list(values: &[String], rendezvous: bool) -> Result<Vec<String>, String> {
    if values.len() > MAX_CANDIDATES {
        return Err("每类最多 32 个候选".into());
    }
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for raw in values {
        let normalized = if rendezvous {
            normalize_rendezvous_candidate(raw)?
        } else {
            normalize_relay_candidate(raw)?
        };
        if out.contains(&normalized) {
            return Err("候选规范化后重复".into());
        }
        out.push(normalized);
    }
    Ok(out)
}

fn parse_candidate(input: &str, rendezvous: bool) -> Result<String, String> {
    let base_err = |msg: &str| -> String {
        if rendezvous {
            RENDEZVOUS_FIXED.to_string()
        } else {
            msg.to_string()
        }
    };
    let s = input.trim();
    if s.is_empty() {
        return Err(base_err("请输入中继地址"));
    }
    if s.chars().count() > 2048 {
        return Err(base_err("地址过长"));
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(base_err("地址不能包含空白或控制字符"));
    }
    let (scheme, rest) = s
        .split_once("://")
        .ok_or_else(|| base_err("地址要以 http:// 或 https:// 开头"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(base_err("地址要以 http:// 或 https:// 开头"));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(base_err("中继地址不能包含查询参数或片段"));
    }
    let slash = rest.find('/');
    let authority = slash.map_or(rest, |i| &rest[..i]);
    let path = slash.map_or("", |i| &rest[i..]);
    if authority.is_empty() {
        return Err(base_err("地址里没有有效的主机名"));
    }
    if authority.contains('@') {
        return Err(base_err("中继地址不能包含用户信息"));
    }
    let (host, port_text) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| base_err("地址里没有有效的主机名"))?;
        let inside = &after_bracket[..end];
        if inside.is_empty() {
            return Err(base_err("地址里没有有效的主机名"));
        }
        let host = &authority[..end + 2];
        let rem = &authority[end + 2..];
        if rem.is_empty() {
            (host, None)
        } else if let Some(port) = rem.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err(base_err("地址里没有有效的主机名"));
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(base_err("地址里没有有效的主机名"));
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() || host == "[]" {
        return Err(base_err("地址里没有有效的主机名"));
    }
    let mut authority_norm = host.to_ascii_lowercase();
    if let Some(port_text) = port_text {
        let port: u16 = port_text
            .parse()
            .map_err(|_| base_err(&format!("端口不是数字：{port_text}")))?;
        if port == 0 || port_text.starts_with('0') {
            return Err(base_err(&format!("端口超出范围：{port_text}")));
        }
        authority_norm.push(':');
        authority_norm.push_str(&port.to_string());
    }
    if rendezvous {
        let path_norm = match path {
            "" => return Err(RENDEZVOUS_FIXED.to_string()),
            "/pkarr" => "/pkarr",
            "/pkarr/" => "/pkarr",
            _ => return Err(RENDEZVOUS_FIXED.to_string()),
        };
        Ok(format!("{scheme}://{authority_norm}{path_norm}"))
    } else {
        let path = path.trim_end_matches('/');
        Ok(format!("{scheme}://{authority_norm}{path}"))
    }
}

pub fn normalize_relay_candidate(input: &str) -> Result<String, String> {
    parse_candidate(input, false)
}

pub fn normalize_rendezvous_candidate(input: &str) -> Result<String, String> {
    parse_candidate(input, true)
}

impl<'de> Deserialize<'de> for ConnectionSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SettingsVisitor;
        impl<'de> Visitor<'de> for SettingsVisitor {
            type Value = ConnectionSettings;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("连接设置 JSON 对象")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut seen: Vec<String> = Vec::new();
                let mut version: Option<u32> = None;
                let mut seeded: Option<bool> = None;
                let mut relay_candidates: Option<Vec<String>> = None;
                let mut relay_public_fallback: Option<bool> = None;
                let mut rendezvous_candidates: Option<Vec<String>> = None;
                let mut rendezvous_public_fallback: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if seen.contains(&key) {
                        return Err(de::Error::custom("重复 key"));
                    }
                    seen.push(key.clone());
                    match key.as_str() {
                        "version" => version = Some(map.next_value::<u32>()?),
                        "seeded" => seeded = Some(map.next_value::<bool>()?),
                        "relay_candidates" => relay_candidates = Some(map.next_value::<Vec<String>>()?),
                        "relay_public_fallback" => relay_public_fallback = Some(map.next_value::<bool>()?),
                        "rendezvous_candidates" => rendezvous_candidates = Some(map.next_value::<Vec<String>>()?),
                        "rendezvous_public_fallback" => rendezvous_public_fallback = Some(map.next_value::<bool>()?),
                        other => return Err(de::Error::custom(format!("未知字段 {other}"))),
                    }
                }
                let version = version.ok_or_else(|| de::Error::custom("缺少 version"))?;
                if version != PREFS_KEY_VERSION {
                    return Err(de::Error::custom("不支持的 version"));
                }
                let seeded = seeded.ok_or_else(|| de::Error::custom("缺少 seeded"))?;
                if !seeded {
                    return Err(de::Error::custom("seeded 必须为 true"));
                }
                let relay_candidates = relay_candidates.ok_or_else(|| de::Error::custom("缺少 relay_candidates"))?;
                let relay_public_fallback = relay_public_fallback.ok_or_else(|| de::Error::custom("缺少 relay_public_fallback"))?;
                let rendezvous_candidates = rendezvous_candidates.ok_or_else(|| de::Error::custom("缺少 rendezvous_candidates"))?;
                let rendezvous_public_fallback = rendezvous_public_fallback.ok_or_else(|| de::Error::custom("缺少 rendezvous_public_fallback"))?;
                if relay_candidates.len() > MAX_CANDIDATES || rendezvous_candidates.len() > MAX_CANDIDATES {
                    return Err(de::Error::custom("每类最多 32 个候选"));
                }
                let relay_candidates = normalize_list(&relay_candidates, false).map_err(de::Error::custom)?;
                let rendezvous_candidates = normalize_list(&rendezvous_candidates, true).map_err(de::Error::custom)?;
                Ok(ConnectionSettings {
                    version,
                    seeded,
                    relay_candidates,
                    relay_public_fallback,
                    rendezvous_candidates,
                    rendezvous_public_fallback,
                })
            }
        }
        deserializer.deserialize_map(SettingsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_effective_lists() {
        let s = ConnectionSettings::default();
        assert_eq!(s.relay_candidates, vec![DEFAULT_RELAY]);
        assert_eq!(s.rendezvous_candidates, vec![DEFAULT_RENDEZVOUS_1, DEFAULT_RENDEZVOUS_2]);
        assert!(s.relay_public_fallback, "R291 新装中继公共后备默认 true");
        assert!(!s.rendezvous_public_fallback, "碰头公共后备默认仍 false");
        assert_eq!(s.effective_relays(), vec![DEFAULT_RELAY, "default"]);
        assert_eq!(s.effective_rendezvous(), vec![DEFAULT_RENDEZVOUS_1, DEFAULT_RENDEZVOUS_2]);
        let json = s.to_json();
        assert_eq!(ConnectionSettings::from_json(&json).unwrap(), s);
        let explicit_off = ConnectionSettings::from_json(&s.to_json().replace("\"relay_public_fallback\":true", "\"relay_public_fallback\":false")).unwrap();
        assert!(!explicit_off.relay_public_fallback, "已保存显式 false 不得被默认值覆盖");
        assert_eq!(explicit_off.effective_relays(), vec![DEFAULT_RELAY]);
        let empty = ConnectionSettings::public_fallback_only();
        assert_eq!(empty.effective_relays(), vec!["default"]);
        let off = ConnectionSettings { relay_public_fallback: false, rendezvous_public_fallback: false, relay_candidates: vec![], rendezvous_candidates: vec![], ..empty };
        assert_eq!(off.effective_relays(), vec!["disabled"]);
        assert_eq!(off.effective_rendezvous(), vec!["disabled"]);
    }

    #[test]
    fn rejects_corrupt_settings() {
        let base = ConnectionSettings::default().to_json();
        assert!(ConnectionSettings::from_json(&base.replace("\"seeded\":true", "\"seeded\":false")).is_err());
        assert!(ConnectionSettings::from_json(&base.replace("\"version\":1", "\"version\":2")).is_err());
        assert!(ConnectionSettings::from_json(&base.replace("signal.bewith.link", "a?b=1")).is_err());
        assert!(ConnectionSettings::from_json(&base.replace("signal.bewith.link/pkarr", "signal.bewith.link/other")).is_err());
        assert!(ConnectionSettings::from_json(r#"{"version":1,"version":1}"#).is_err());
        let dup = r#"{"version":1,"seeded":true,"relay_candidates":["https://a.example","https://a.example"],"relay_public_fallback":false,"rendezvous_candidates":["https://signal.bewith.link/pkarr"],"rendezvous_public_fallback":false}"#;
        assert!(ConnectionSettings::from_json(dup).is_err());
        let canon = r#"{"version":1,"seeded":true,"relay_candidates":["https://signal.bewith.link/PING"],"relay_public_fallback":false,"rendezvous_candidates":["https://signal.bewith.link/pkarr"],"rendezvous_public_fallback":false}"#;
        let parsed = ConnectionSettings::from_json(canon).unwrap();
        assert_eq!(parsed.relay_candidates[0], "https://signal.bewith.link/PING");
        assert!(normalize_relay_candidate("https://u:p@host.example").is_err());
        assert!(normalize_rendezvous_candidate("http://host.example/pkarr/").is_ok());
    }
}
