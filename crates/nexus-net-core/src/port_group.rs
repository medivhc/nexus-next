//! 多端口服务组（R159）：设备主人显式发布的一组 TCP/UDP 端口。`<设备>.internal` 只放行这些端口。
//!
//! 纯逻辑：端口写法的解析、格式化、校验和查找。

use serde::{Deserialize, Serialize};

/// 一个组最多包含这么多个端口（所有区间加起来）。不提供“全部端口”的写法。
pub const MAX_PORTS_PER_GROUP: u32 = 128;

/// 端口的传输协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PortProto {
    Tcp,
    Udp,
}

impl PortProto {
    pub fn as_str(self) -> &'static str {
        match self {
            PortProto::Tcp => "tcp",
            PortProto::Udp => "udp",
        }
    }
}

impl core::fmt::Display for PortProto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 一段端口：`first..=last`，同一个协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortRange {
    pub proto: PortProto,
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn contains(&self, proto: PortProto, port: u16) -> bool {
        self.proto == proto && (self.first..=self.last).contains(&port)
    }

    pub fn len(&self) -> u32 {
        u32::from(self.last) - u32::from(self.first) + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    fn overlaps(&self, other: &PortRange) -> bool {
        self.proto == other.proto && self.first <= other.last && other.first <= self.last
    }

    /// 解析 `47984/tcp` 或 `47998-48000/udp`。
    pub fn parse(s: &str) -> Result<PortRange, String> {
        let s = s.trim();
        let (ports, proto) = s.split_once('/').ok_or_else(|| format!("端口应写成 <端口>/tcp、<端口>/udp 或 <起>-<止>/udp：{s}"))?;
        let proto = match proto.trim().to_ascii_lowercase().as_str() {
            "tcp" => PortProto::Tcp,
            "udp" => PortProto::Udp,
            other => return Err(format!("不认识的协议 {other}：只能是 tcp 或 udp（{s}）")),
        };
        let port = |p: &str| -> Result<u16, String> {
            match p.trim().parse::<u16>() {
                Ok(0) | Err(_) => Err(format!("端口号应在 1–65535 之间：{s}")),
                Ok(n) => Ok(n),
            }
        };
        let (first, last) = match ports.split_once('-') {
            Some((a, b)) => (port(a)?, port(b)?),
            None => {
                let p = port(ports)?;
                (p, p)
            }
        };
        if first > last {
            return Err(format!("端口区间要从小到大：{s}"));
        }
        Ok(PortRange { proto, first, last })
    }
}

impl core::fmt::Display for PortRange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.first == self.last {
            write!(f, "{}/{}", self.first, self.proto)
        } else {
            write!(f, "{}-{}/{}", self.first, self.last, self.proto)
        }
    }
}

/// 解析逗号分隔（也可以多次给出）的端口列表并校验：不能为空、不能自相重叠、总数不超过上限。结果按协议和端口排序。
pub fn parse_ports<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Vec<PortRange>, String> {
    let mut out = Vec::new();
    for item in items {
        for part in item.split(',') {
            if part.trim().is_empty() {
                continue;
            }
            out.push(PortRange::parse(part)?);
        }
    }
    validate(&mut out)?;
    Ok(out)
}

/// 校验一组端口（排序）：不能为空、不能自相重叠、总数不超过 [`MAX_PORTS_PER_GROUP`]。
pub fn validate(ports: &mut [PortRange]) -> Result<(), String> {
    if ports.is_empty() {
        return Err("端口组至少要有一个端口，例如 --ports 47984/tcp,47998-48000/udp".into());
    }
    ports.sort();
    for pair in ports.windows(2) {
        if pair[0].overlaps(&pair[1]) {
            return Err(format!("端口重复：{} 与 {}", pair[0], pair[1]));
        }
    }
    let total: u32 = ports.iter().map(PortRange::len).sum();
    if total > MAX_PORTS_PER_GROUP {
        return Err(format!("一个端口组最多 {MAX_PORTS_PER_GROUP} 个端口（现在 {total} 个）：只发布应用真正需要的端口"));
    }
    Ok(())
}

/// 两组端口里同协议重叠的第一对（用来拒绝同一设备上端口归属两个组）。
pub fn first_overlap(a: &[PortRange], b: &[PortRange]) -> Option<(PortRange, PortRange)> {
    a.iter().find_map(|x| b.iter().find(|y| x.overlaps(y)).map(|y| (*x, *y)))
}

/// 端口是否在这组里。
pub fn contains(ports: &[PortRange], proto: PortProto, port: u16) -> bool {
    ports.iter().any(|r| r.contains(proto, port))
}

/// 人看的写法：`47984/tcp,47998-48000/udp`。
pub fn format_ports(ports: &[PortRange]) -> String {
    ports.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moonlight_ports_parse_and_print() {
        let ports = parse_ports(["47984/tcp,47989/tcp,48010/tcp", "47998-48000/UDP"]).unwrap();
        assert_eq!(format_ports(&ports), "47984/tcp,47989/tcp,48010/tcp,47998-48000/udp");
        assert!(contains(&ports, PortProto::Tcp, 47989));
        assert!(contains(&ports, PortProto::Udp, 47999));
        assert!(!contains(&ports, PortProto::Udp, 47989), "TCP 端口不放行 UDP");
        assert!(!contains(&ports, PortProto::Tcp, 8080));
    }

    #[test]
    fn bad_port_lists_are_rejected() {
        for bad in ["", "0/tcp", "70000/tcp", "48000-47998/udp", "80/icmp", "80", "a/tcp", "80/tcp,80/tcp", "1-200/tcp", "10-20/udp,15/udp"] {
            assert!(parse_ports([bad]).is_err(), "{bad:?} 应当被拒绝");
        }
        assert!(parse_ports(["1-128/tcp"]).is_ok());
        assert!(parse_ports(["80/tcp,80/udp"]).is_ok(), "同一端口号的 TCP 与 UDP 不冲突");
    }

    #[test]
    fn overlaps_between_groups_are_found_per_protocol() {
        let a = parse_ports(["47984/tcp,47998-48000/udp"]).unwrap();
        let b = parse_ports(["48000/udp"]).unwrap();
        let c = parse_ports(["48000/tcp"]).unwrap();
        assert!(first_overlap(&a, &b).is_some());
        assert!(first_overlap(&a, &c).is_none());
    }
}
