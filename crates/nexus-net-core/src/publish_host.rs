//! 本机服务发布目标主机校验（R287）：纯逻辑，不解析 DNS、不触碰系统网络。
//! 允许集合：IPv4 回环 127/8、RFC1918 私有 10/8、172.16/12、192.168/16 与 IPv6 回环 ::1。

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishHostError {
    Syntax,
    Unspecified,
    BroadcastOrMulticast,
    LinkLocalOrMetadata,
    NotPrivate,
}

impl PublishHostError {
    pub fn message(self) -> &'static str {
        match self {
            PublishHostError::Syntax => "目标主机须为 IPv4 或 IPv6 字面地址（不支持主机名、协议、端口、方括号或网卡名）",
            PublishHostError::Unspecified => "不能发布未指定地址（0.0.0.0 或 ::）",
            PublishHostError::BroadcastOrMulticast => "不能发布广播或组播地址",
            PublishHostError::LinkLocalOrMetadata => "不能发布链路本地或云元数据地址（如 169.254.169.254）",
            PublishHostError::NotPrivate => "只能发布本机回环或局域网私有地址（127.0.0.0/8、10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、::1）",
        }
    }
}

fn is_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            matches!(
                o,
                [169, 254, 169, 254]
                    | [169, 254, 170, 2]
                    | [100, 100, 100, 200]
                    | [168, 63, 129, 16]
            )
        }
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || v6 == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_rfc1918(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

/// 对已是 IpAddr 的运行时入参执行同一分类（CLI/Ctl 直连兜底）。
pub fn check_publish_ip(ip: IpAddr) -> Result<(), PublishHostError> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return Err(PublishHostError::Unspecified);
            }
            if v4 == Ipv4Addr::BROADCAST || v4.is_multicast() {
                return Err(PublishHostError::BroadcastOrMulticast);
            }
            if is_metadata(ip) || is_link_local(ip) {
                return Err(PublishHostError::LinkLocalOrMetadata);
            }
            if v4.is_loopback() || is_rfc1918(v4) {
                Ok(())
            } else {
                Err(PublishHostError::NotPrivate)
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err(PublishHostError::Unspecified);
            }
            let segs = v6.segments();
            if (segs[0] & 0xff00) == 0xff00 {
                return Err(PublishHostError::BroadcastOrMulticast);
            }
            if is_metadata(ip) || is_link_local(ip) {
                return Err(PublishHostError::LinkLocalOrMetadata);
            }
            if v6 == Ipv6Addr::LOCALHOST {
                Ok(())
            } else {
                Err(PublishHostError::NotPrivate)
            }
        }
    }
}

/// 去首尾 ASCII 空白、解析 IP 字面量、按规则分类并返回原值（不解析 DNS）。
pub fn parse_publish_host(text: &str) -> Result<IpAddr, PublishHostError> {
    let s = text.trim_matches(|c: char| c.is_ascii_whitespace());
    if s.is_empty() || s.len() > 45 {
        return Err(PublishHostError::Syntax);
    }
    if s.chars().any(|c| c.is_ascii_whitespace() || c.is_ascii_control() || !c.is_ascii()) {
        return Err(PublishHostError::Syntax);
    }
    if !s.contains(':') {
        // IPv4 必须四段十进制、无前导零（唯一例外 "0"）。
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return Err(PublishHostError::Syntax);
        }
        for part in parts {
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PublishHostError::Syntax);
            }
            if part.len() > 1 && part.starts_with('0') {
                return Err(PublishHostError::Syntax);
            }
            if part.parse::<u16>().map(|v| v > 255).unwrap_or(true) {
                return Err(PublishHostError::Syntax);
            }
        }
    }
    let ip: IpAddr = s.parse().map_err(|_| PublishHostError::Syntax)?;
    check_publish_ip(ip)?;
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;

    #[test]
    fn classification_table() {
        for ok in ["127.0.0.1", "127.5.6.7", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.23", "::1", "0:0:0:0:0:0:0:1", "::0001", " 192.168.1.23 "] {
            assert!(parse_publish_host(ok).is_ok(), "{ok}");
        }
        for (input, expected) in [
            ("0.0.0.0", PublishHostError::Unspecified),
            ("::", PublishHostError::Unspecified),
            ("255.255.255.255", PublishHostError::BroadcastOrMulticast),
            ("224.0.0.1", PublishHostError::BroadcastOrMulticast),
            ("ff02::1", PublishHostError::BroadcastOrMulticast),
            ("169.254.169.254", PublishHostError::LinkLocalOrMetadata),
            ("169.254.0.1", PublishHostError::LinkLocalOrMetadata),
            ("100.100.100.200", PublishHostError::LinkLocalOrMetadata),
            ("fe80::1", PublishHostError::LinkLocalOrMetadata),
            ("fd00:ec2::254", PublishHostError::LinkLocalOrMetadata),
            ("192.0.2.1", PublishHostError::NotPrivate),
            ("100.64.0.1", PublishHostError::NotPrivate),
            ("fd00::1", PublishHostError::NotPrivate),
            ("::ffff:127.0.0.1", PublishHostError::NotPrivate),
            ("::ffff:169.254.169.254", PublishHostError::NotPrivate),
            ("localhost", PublishHostError::Syntax),
            ("http://192.168.1.23", PublishHostError::Syntax),
            ("192.168.1.23:5555", PublishHostError::Syntax),
            ("192.168.1.0/24", PublishHostError::Syntax),
            ("[::1]", PublishHostError::Syntax),
            ("fe80::1%wlan0", PublishHostError::Syntax),
            ("192.168.001.023", PublishHostError::Syntax),
            ("", PublishHostError::Syntax),
            ("192.168.1", PublishHostError::Syntax),
        ] {
            assert_eq!(parse_publish_host(input), Err(expected), "{input}");
        }
        assert_eq!(parse_publish_host("192.168.1.23").unwrap(), IpAddr::from_str("192.168.1.23").unwrap());
        assert_eq!(parse_publish_host("0:0:0:0:0:0:0:1").unwrap().to_string(), "::1");
        assert_eq!(parse_publish_host("::0001").unwrap().to_string(), "::1");
    }
}
