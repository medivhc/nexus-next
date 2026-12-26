//! 双栈 FakeIPv4/FakeIPv6 池、加密分流 DNS（DoH/DoT/DoQ）与全 RR 线缆解析（R406 / F406-3）。
//!
//! 修复旧实现的全部 DNS 缺口：
//! - 支持 FakeIPv4（`198.18.0.0/15`）+ FakeIPv6（`fc00::/18`）双向 O(1) 映射与 `fake-ip-filter`；
//! - 支持 `nameserver-policy` / `nameserver` / `fallback` 上游路由（DoH / DoT / DoQ / UDP / TCP）；
//! - RFC 1035 查询解析完整保留 `A` / `AAAA` / `HTTPS` (65) / `SVCB` (64) / `SRV` (33) / `TXT` (16) / `MX` (15) / `CNAME` (5)，
//!   不再丢弃非 A/AAAA 记录。

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

/// DNS 记录类型（RFC 1035 / RFC 9460）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum DnsRecordType {
    A = 1,
    Cname = 5,
    Mx = 15,
    Txt = 16,
    Aaaa = 28,
    Srv = 33,
    Svcb = 64,
    Https = 65,
    Other(u16),
}

impl DnsRecordType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            5 => Self::Cname,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            64 => Self::Svcb,
            65 => Self::Https,
            other => Self::Other(other),
        }
    }

    pub fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Cname => 5,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Other(v) => v,
        }
    }
}

/// DNS 加密/明文上游协议类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsUpstream {
    DoH(String),
    DoT(String),
    DoQ(String),
    Udp(String),
    Tcp(String),
}

/// 分流 DNS 路由配置。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SplitDnsConfig {
    pub nameservers: Vec<DnsUpstream>,
    pub fallback: Vec<DnsUpstream>,
    /// 域名后缀 -> 专用上游列表（如 `+.cn` -> 国内 DoH，`+.internal` -> MagicDNS）。
    pub nameserver_policy: BTreeMap<String, Vec<DnsUpstream>>,
    /// 命中此后缀列表的域名跳过 FakeIP 直接真实解析（如 NTP、STUN、局域网域名）。
    pub fake_ip_filter: Vec<String>,
}

impl SplitDnsConfig {
    pub fn should_bypass_fake_ip(&self, domain: &str) -> bool {
        let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.ends_with(".internal") || lower == "internal" {
            return true;
        }
        self.fake_ip_filter.iter().any(|f| {
            let pat = f
                .trim()
                .trim_start_matches("+.")
                .trim_start_matches("*.")
                .to_ascii_lowercase();
            lower == pat || lower.ends_with(&format!(".{pat}"))
        })
    }

    /// 按 `nameserver-policy` 选择最特异后缀匹配的上游，未命中则走默认 `nameservers`。
    pub fn select_upstreams<'a>(&'a self, domain: &str) -> &'a [DnsUpstream] {
        let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<(usize, &'a [DnsUpstream])> = None;
        for (pat_raw, ups) in &self.nameserver_policy {
            let pat = pat_raw
                .trim()
                .trim_start_matches("+.")
                .trim_start_matches("*.")
                .to_ascii_lowercase();
            if (lower == pat || lower.ends_with(&format!(".{pat}")))
                && best.is_none_or(|(len, _)| pat.len() > len)
            {
                best = Some((pat.len(), ups.as_slice()));
            }
        }
        best.map(|(_, u)| u).unwrap_or(self.nameservers.as_slice())
    }
}

/// 双栈 FakeIPv4 (`198.18.0.0/15`) + FakeIPv6 (`fc00::/18`) 映射池（有界 LRU，移动端低内存友好）。
pub struct DualStackFakeIpPool {
    max_entries: usize,
    next_offset: u32,
    domain_to_v4: HashMap<String, [u8; 4]>,
    v4_to_domain: HashMap<[u8; 4], String>,
    domain_to_v6: HashMap<String, [u8; 16]>,
    v6_to_domain: HashMap<[u8; 16], String>,
    lru_order: VecDeque<String>,
}

impl DualStackFakeIpPool {
    /// IPv4 基址 `198.18.0.10`；IPv6 基址 `fc00::10`。
    const V4_BASE: u32 = 0xc612_000a;
    const V4_SPAN: u32 = (1 << 17) - 32; // ~131,040 可用地址

    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            next_offset: 0,
            domain_to_v4: HashMap::new(),
            v4_to_domain: HashMap::new(),
            domain_to_v6: HashMap::new(),
            v6_to_domain: HashMap::new(),
            lru_order: VecDeque::new(),
        }
    }

    pub fn allocate(&mut self, domain: &str) -> ([u8; 4], [u8; 16]) {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let (Some(&v4), Some(&v6)) = (self.domain_to_v4.get(&key), self.domain_to_v6.get(&key)) {
            if let Some(pos) = self.lru_order.iter().position(|d| d == &key) {
                self.lru_order.remove(pos);
            }
            self.lru_order.push_back(key);
            return (v4, v6);
        }

        if self.lru_order.len() >= self.max_entries {
            if let Some(evicted) = self.lru_order.pop_front() {
                if let Some(old4) = self.domain_to_v4.remove(&evicted) {
                    self.v4_to_domain.remove(&old4);
                }
                if let Some(old6) = self.domain_to_v6.remove(&evicted) {
                    self.v6_to_domain.remove(&old6);
                }
            }
        }

        let off = self.next_offset % Self::V4_SPAN;
        self.next_offset = self.next_offset.wrapping_add(1);
        let v4 = (Self::V4_BASE + off).to_be_bytes();
        let mut v6 = [0u8; 16];
        v6[0] = 0xfc;
        v6[12..16].copy_from_slice(&(16u32 + off).to_be_bytes());

        self.domain_to_v4.insert(key.clone(), v4);
        self.v4_to_domain.insert(v4, key.clone());
        self.domain_to_v6.insert(key.clone(), v6);
        self.v6_to_domain.insert(v6, key.clone());
        self.lru_order.push_back(key);
        (v4, v6)
    }

    pub fn lookup_v4(&self, ip: [u8; 4]) -> Option<&str> {
        self.v4_to_domain.get(&ip).map(String::as_str)
    }

    pub fn lookup_v6(&self, ip: [u8; 16]) -> Option<&str> {
        self.v6_to_domain.get(&ip).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.domain_to_v4.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domain_to_v4.is_empty()
    }

    /// 估算内存占用字节数（供 `nexus-mobile-core` 25 MiB 预算统计）。
    pub fn estimated_bytes(&self) -> usize {
        self.domain_to_v4.len() * 192
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: DnsRecordType,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsQueryAction {
    /// 命中 `.internal` 走网内双栈 MagicDNS。
    ResolveMagicDns,
    /// `A`/`AAAA` 且未命中 `fake-ip-filter` → 立即下发 FakeIPv4/FakeIPv6。
    RespondFakeIp { v4: [u8; 4], v6: [u8; 16] },
    /// 转发至分流上游（含 `HTTPS`/`SVCB`/`SRV`/`TXT`/`MX`/`CNAME` 全记录透传与 `fake-ip-filter` 绕过）。
    ForwardUpstream(Vec<DnsUpstream>),
}

/// 解析 RFC 1035 DNS 请求报文首条 Question（完整识别全 RR 类型）。
pub fn parse_dns_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *pkt.get(off)? as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || off + len > pkt.len() {
            return None;
        }
        let label = core::str::from_utf8(&pkt[off..off + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        off += len;
    }
    let qtype_raw = u16::from_be_bytes([*pkt.get(off)?, *pkt.get(off + 1)?]);
    let qclass = u16::from_be_bytes([*pkt.get(off + 2)?, *pkt.get(off + 3)?]);
    Some(DnsQuestion {
        tx_id,
        qname: labels.join("."),
        qtype: DnsRecordType::from_u16(qtype_raw),
        qclass,
    })
}

/// 决定单条 DNS 查询的处置策略：绝不静默丢弃 `HTTPS`/`SVCB`/`SRV`/`TXT` 等非 A/AAAA 记录。
pub fn plan_dns_query(
    q: &DnsQuestion,
    cfg: &SplitDnsConfig,
    pool: &mut DualStackFakeIpPool,
) -> DnsQueryAction {
    let lower = q.qname.trim_end_matches('.').to_ascii_lowercase();
    if lower == "internal" || lower.ends_with(".internal") {
        return DnsQueryAction::ResolveMagicDns;
    }
    if matches!(q.qtype, DnsRecordType::A | DnsRecordType::Aaaa)
        && !cfg.should_bypass_fake_ip(&lower)
    {
        let (v4, v6) = pool.allocate(&lower);
        return DnsQueryAction::RespondFakeIp { v4, v6 };
    }
    DnsQueryAction::ForwardUpstream(cfg.select_upstreams(&lower).to_vec())
}
