//! R292：中继出口保护、VPN 假 DNS 拒绝与 DNS 来源选择契约。
//!
//! - socket 创建点 A/B：拨号前调用 `EgressProtector`/`NetworkBinder`，失败即
//!   fail-closed（不 connect/send，错误含 `relay_egress_blocked`）。
//! - C 解析来源：独立于 vendor DNS 解析器，拒绝 `198.18.0.0/16` 与 VPN 自身
//!   DNS，只允许底层物理 DNS / IP literal / ≤300s 非 VPN 缓存；全部不可用时
//!   fail-closed，绝不查询 VPN 假 DNS。

use std::collections::HashMap;
use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpSocket;

/// 底层非 VPN Network 的不透明句柄（Android 实现映射到 `Network` 对象）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkHandle(pub u64);

/// 保护/绑定 socket 的结果；失败必须阻止拨号。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtectOutcome {
    Protected(NetworkHandle),
    ProtectFailed(String),
    NoUnderlyingNetwork,
}

/// A 层：Nexus Android/JNI 提供的 socket 保护能力（`VpnService.protect(fd)`）。
pub trait EgressProtector: Send + Sync + Debug {
    fn protect_socket(&self, fd: i32) -> ProtectOutcome;
}

/// A/B 层：获取底层非 VPN Network 并绑定 socket（`Network.bindSocket(fd)`）。
pub trait NetworkBinder: Send + Sync + Debug {
    fn underlying_network(&self) -> ProtectOutcome;
    fn bind_socket(&self, fd: i32) -> ProtectOutcome {
        match self.underlying_network() {
            ProtectOutcome::Protected(h) => {
                let _ = fd;
                ProtectOutcome::Protected(h)
            }
            other => other,
        }
    }
}

/// R292：C 层解析结果/来源；`resolver_source` 与 `dns_server` 进入诊断事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResolution {
    pub addrs: Vec<IpAddr>,
    pub resolver_source: &'static str,
    pub dns_server: Option<IpAddr>,
}

impl DnsResolution {
    pub fn label(&self) -> String {
        format!(
            "resolver_source={} dns_server={}",
            self.resolver_source,
            self.dns_server.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
        )
    }
}

/// R292：可注入 DNS 解析器（Android 侧用底层非 VPN 物理 DNS 实现）。
pub trait RelayDnsResolver: Send + Sync + Debug {
    fn resolve(&self, host: &str, port: u16) -> Result<DnsResolution, String>;
}

static PROTECTOR: RwLock<Option<Arc<dyn EgressProtector>>> = RwLock::new(None);
static BINDER: RwLock<Option<Arc<dyn NetworkBinder>>> = RwLock::new(None);
static DNS_RESOLVER: RwLock<Option<Arc<dyn RelayDnsResolver>>> = RwLock::new(None);

pub fn set_global_protector(protector: Option<Arc<dyn EgressProtector>>) {
    *PROTECTOR.write().unwrap_or_else(|e| e.into_inner()) = protector;
}
pub fn set_global_binder(binder: Option<Arc<dyn NetworkBinder>>) {
    *BINDER.write().unwrap_or_else(|e| e.into_inner()) = binder;
}
pub fn set_global_dns_resolver(resolver: Option<Arc<dyn RelayDnsResolver>>) {
    *DNS_RESOLVER.write().unwrap_or_else(|e| e.into_inner()) = resolver;
}
/// 是否安装了全局 EgressProtector/NetworkBinder（用于诊断 socket_bypass 标注）。
pub fn egress_protection_installed() -> bool {
    global_protector().is_some() || global_binder().is_some()
}
fn global_protector() -> Option<Arc<dyn EgressProtector>> {
    PROTECTOR.read().unwrap_or_else(|e| e.into_inner()).clone()
}
fn global_binder() -> Option<Arc<dyn NetworkBinder>> {
    BINDER.read().unwrap_or_else(|e| e.into_inner()).clone()
}
fn global_dns_resolver() -> Option<Arc<dyn RelayDnsResolver>> {
    DNS_RESOLVER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `relay_egress_blocked` 统一错误：保护失败/无底层网络/无可用物理 DNS 时 fail-closed。
pub fn egress_blocked(reason: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("relay_egress_blocked: {reason}"))
}

/// 在创建 socket 后、connect/send 前执行保护与绑定；任一失败返回 `relay_egress_blocked`，
/// 调用方不得继续拨号。
pub fn authorize_socket(
    protector: Option<&dyn EgressProtector>,
    binder: Option<&dyn NetworkBinder>,
    fd: i32,
) -> io::Result<Option<NetworkHandle>> {
    let mut handle = None;
    if let Some(binder) = binder {
        match binder.bind_socket(fd) {
            ProtectOutcome::Protected(h) => handle = Some(h),
            ProtectOutcome::ProtectFailed(reason) => {
                return Err(egress_blocked(format!("底层网络绑定失败：{reason}")));
            }
            ProtectOutcome::NoUnderlyingNetwork => {
                return Err(egress_blocked("没有可用的底层非 VPN 网络（NoUnderlyingNetwork）"));
            }
        }
    }
    if let Some(protector) = protector {
        match protector.protect_socket(fd) {
            ProtectOutcome::Protected(h) => handle = Some(h),
            ProtectOutcome::ProtectFailed(reason) => {
                return Err(egress_blocked(format!("socket 保护失败：{reason}")));
            }
            ProtectOutcome::NoUnderlyingNetwork => {
                return Err(egress_blocked("没有可用的底层非 VPN 网络（NoUnderlyingNetwork）"));
            }
        }
    }
    Ok(handle)
}

/// 可注入的“先保护、再拨号”helper：保护失败时不调用 `dial`（拨号计数保持 0），
/// 成功时把底层 Network 句柄传给 `dial`。
pub async fn guard_before_dial<T, F, Fut>(
    protector: Option<&dyn EgressProtector>,
    binder: Option<&dyn NetworkBinder>,
    fd: i32,
    dial: F,
) -> io::Result<T>
where
    F: FnOnce(Option<NetworkHandle>) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let handle = authorize_socket(protector, binder, fd)?;
    dial(handle).await
}

/// R292：`198.18.0.0/16`（含 VPN 假 DNS 198.18.0.2）不得作为中继解析目标。
pub fn is_vpn_fake_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && o[1] == 18
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| is_vpn_fake_dns(IpAddr::V4(v4))),
    }
}

/// R292：fake Android 解析事实（纯逻辑可测）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsFacts {
    pub host_is_ip_literal: bool,
    pub literal_ip: Option<IpAddr>,
    /// 当前 active network（可能是 VPN）的 DNS 服务器。
    pub active_dns: Vec<IpAddr>,
    /// `NET_CAPABILITY_NOT_VPN` / 底层物理网络的 DNS 服务器。
    pub physical_dns: Vec<IpAddr>,
    pub physical_dns_reachable: bool,
    pub cached_ip: Option<IpAddr>,
    pub cached_age_ms: Option<u64>,
    pub vpn_running: bool,
}

/// R292：解析来源选择结果。`blocked` 为 None 表示可选源；否则必须 fail-closed。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsPlan {
    pub resolver_source: &'static str,
    pub dns_server: Option<IpAddr>,
    pub target_ip: Option<IpAddr>,
    pub blocked: Option<String>,
}

impl DnsPlan {
    pub fn ensure_allowed(&self) -> Result<DnsResolution, String> {
        if let Some(reason) = &self.blocked {
            return Err(format!("relay_egress_blocked: {reason}"));
        }
        if let Some(ip) = self.target_ip {
            if is_vpn_fake_dns(ip) {
                return Err("relay_egress_blocked: 拒绝将 VPN 假 DNS 网段作为中继地址".into());
            }
        } else if self.resolver_source != "underlying-dns" {
            return Err("relay_egress_blocked: 没有可解析目标".into());
        }
        Ok(DnsResolution {
            addrs: self.target_ip.into_iter().collect(),
            resolver_source: self.resolver_source,
            dns_server: self.dns_server,
        })
    }
}

/// R292：按契约选择解析来源：IP literal → 底层物理 DNS（拒绝 198.18/16 与 VPN DNS）
/// → ≤300s 非 VPN 缓存 → fail-closed；绝不回退到 VPN 假 DNS。
pub fn plan_relay_dns(facts: &DnsFacts) -> DnsPlan {
    if facts.host_is_ip_literal {
        if let Some(ip) = facts.literal_ip {
            if is_vpn_fake_dns(ip) {
                return DnsPlan {
                    resolver_source: "vpn-rejected",
                    dns_server: None,
                    target_ip: None,
                    blocked: Some("IP literal 落在 198.18.0.0/16 VPN 假地址网段".into()),
                };
            }
            return DnsPlan {
                resolver_source: "ip-literal",
                dns_server: None,
                target_ip: Some(ip),
                blocked: None,
            };
        }
    }
    let vpn_active_dns: Vec<IpAddr> = if facts.vpn_running { facts.active_dns.clone() } else { Vec::new() };
    let rejected_vpn_dns = !vpn_active_dns.is_empty();
    let valid_physical: Vec<IpAddr> = facts
        .physical_dns
        .iter()
        .copied()
        .filter(|ip| !is_vpn_fake_dns(*ip) && !vpn_active_dns.contains(ip))
        .collect();
    if !valid_physical.is_empty() && facts.physical_dns_reachable {
        return DnsPlan {
            resolver_source: "underlying-dns",
            dns_server: Some(valid_physical[0]),
            target_ip: facts.cached_ip.filter(|ip| !is_vpn_fake_dns(*ip)),
            blocked: None,
        };
    }
    // 物理 DNS 不可达/无物理 DNS：先尝试 ≤300s 非 VPN 缓存，再 fail-closed。
    if let (Some(ip), Some(age)) = (facts.cached_ip, facts.cached_age_ms) {
        if age <= RELAY_IP_CACHE_TTL.as_millis() as u64 && !is_vpn_fake_dns(ip) {
            return DnsPlan {
                resolver_source: "cached-ip",
                dns_server: None,
                target_ip: Some(ip),
                blocked: None,
            };
        }
    }
    let source = if rejected_vpn_dns || facts.active_dns.iter().any(|ip| is_vpn_fake_dns(*ip)) {
        "vpn-rejected"
    } else if facts.physical_dns.is_empty() {
        "none"
    } else {
        "underlying-dns"
    };
    let reason = if source == "vpn-rejected" {
        "检测到 VPN 假 DNS（198.18.0.0/16），底层物理 DNS 不可用且无有效缓存/IP literal；拒绝查询假 DNS"
    } else if facts.physical_dns.is_empty() {
        "没有可用的底层物理 DNS，且无有效缓存/IP literal"
    } else {
        "底层物理 DNS 不可达，且无有效缓存/IP literal"
    };
    DnsPlan {
        resolver_source: source,
        dns_server: valid_physical.first().copied(),
        target_ip: None,
        blocked: Some(reason.into()),
    }
}

/// R292：非 VPN 成功解析缓存 TTL 上限 300s；网络/代理变更立即失效。
pub const RELAY_IP_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub ip: IpAddr,
    pub source: &'static str,
    pub stored_at_ms: u64,
}

#[derive(Default, Debug)]
pub struct RelayIpCache {
    entries: HashMap<String, CacheEntry>,
}

impl RelayIpCache {
    pub fn insert(&mut self, host: &str, ip: IpAddr, source: &'static str, now_ms: u64) -> bool {
        if is_vpn_fake_dns(ip) || source.contains("vpn") {
            return false;
        }
        self.entries.insert(
            host.to_ascii_lowercase(),
            CacheEntry { ip, source, stored_at_ms: now_ms },
        );
        true
    }

    pub fn get(&self, host: &str, now_ms: u64) -> Option<CacheEntry> {
        let entry = self.entries.get(&host.to_ascii_lowercase())?;
        if now_ms.saturating_sub(entry.stored_at_ms) <= RELAY_IP_CACHE_TTL.as_millis() as u64
            && !is_vpn_fake_dns(entry.ip)
        {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }
}

/// 解析中继目标（给探针/直连出口）：IP literal 或全局注入解析器；未注入时系统解析
/// 仍由 `guess_source` 标注为 system-dns（仅非 Android/兼容路径）。
fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.trim_matches(['[', ']']).parse().ok()
}

/// 解析地址并返回 R292 分段信息；若注入了 Android 风格解析器，失败时 fail-closed。
pub async fn resolve_host_addrs(host: &str, port: u16) -> io::Result<(Vec<SocketAddr>, DnsResolution)> {
    if let Some(ip) = parse_ip_literal(host) {
        if is_vpn_fake_dns(ip) {
            return Err(egress_blocked("拒绝 198.18.0.0/16 VPN 假 DNS 地址作为中继目标"));
        }
        return Ok((
            vec![SocketAddr::new(ip, port)],
            DnsResolution { addrs: vec![ip], resolver_source: "ip-literal", dns_server: None },
        ));
    }
    if let Some(resolver) = global_dns_resolver() {
        let res = resolver.resolve(host, port).map_err(egress_blocked)?;
        let addrs = res.addrs.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
        return Ok((addrs, res));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("DNS 解析失败：{e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "DNS 解析无结果"));
    }
    let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
    Ok((
        addrs,
        DnsResolution {
            addrs: ips,
            resolver_source: "system-dns",
            dns_server: None,
        },
    ))
}

/// 创建一个受保护的 TCP socket、绑定底层网络（若配置）后 connect；保护失败不拨号。
async fn connect_socket(addr: SocketAddr) -> io::Result<TcpSocket> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    let protector = global_protector();
    let binder = global_binder();
    authorize_socket(protector.as_deref(), binder.as_deref(), std::os::fd::AsRawFd::as_raw_fd(&socket))?;
    Ok(socket)
}

/// 连接已解析地址；保护/绑定失败立即返回 `relay_egress_blocked`，不执行 connect。
pub async fn connect_addr(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let socket = connect_socket(addr).await?;
    socket.connect(addr).await
}

/// 出口保护/解析的统一拨号入口，返回实际使用的目标地址与解析来源。
pub async fn connect_host(host: &str, port: u16) -> io::Result<(tokio::net::TcpStream, DnsResolution)> {
    let (addrs, resolution) = resolve_host_addrs(host, port).await?;
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        match connect_addr(addr).await {
            Ok(stream) => return Ok((stream, resolution)),
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    return Err(e);
                }
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "没有可拨号的解析地址")))
}

/// R292：探针/诊断里标注出口类型（direct-underlying / egress-proxy）。
pub fn egress_kind(proxy_configured: bool) -> &'static str {
    if proxy_configured {
        "egress-proxy"
    } else {
        "direct-underlying"
    }
}

/// 记录本地 diag `relay.egress`（不含凭据；公共 URL 是公开信息）。
pub fn emit_relay_egress(
    relay: &str,
    host: &str,
    port: u16,
    resolution: &DnsResolution,
    proxy_configured: bool,
    socket_bypass: &str,
) {
    nexus_fabric::diag::emit(
        "relay.egress",
        nexus_fabric::diag::json!({
            "relay": relay,
            "host": host,
            "port": port,
            "resolver_source": resolution.resolver_source,
            "dns_server": resolution.dns_server.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
            "egress": egress_kind(proxy_configured),
            "socket_bypass": socket_bypass,
            "tun_entered": false,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct FakeProvider {
        outcome: ProtectOutcome,
        calls: AtomicUsize,
    }
    impl EgressProtector for FakeProvider {
        fn protect_socket(&self, _fd: i32) -> ProtectOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }
    impl NetworkBinder for FakeProvider {
        fn underlying_network(&self) -> ProtectOutcome {
            self.outcome.clone()
        }
        fn bind_socket(&self, _fd: i32) -> ProtectOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }

    // covers: R292 F292-1
    #[tokio::test]
    async fn fake_provider_protect_failure_blocks_dial_and_success_passes_handle() {
        let dials = AtomicUsize::new(0);
        let fail = FakeProvider {
            outcome: ProtectOutcome::ProtectFailed("vpn protect denied".into()),
            calls: AtomicUsize::new(0),
        };
        let err = guard_before_dial(Some(&fail), Some(&fail), 7, |_handle| {
            dials.fetch_add(1, Ordering::SeqCst);
            async { Ok::<(), io::Error>(()) }
        })
        .await
        .expect_err("保护失败必须 fail-closed");
        assert_eq!(dials.load(Ordering::SeqCst), 0, "保护失败时拨号调用必须为 0 次");
        assert!(err.to_string().contains("relay_egress_blocked"), "{err}");
        assert!(fail.calls.load(Ordering::SeqCst) > 0);

        let none = FakeProvider { outcome: ProtectOutcome::NoUnderlyingNetwork, calls: AtomicUsize::new(0) };
        let dials = AtomicUsize::new(0);
        let err = guard_before_dial(Some(&none), Some(&none), 7, |_| {
            dials.fetch_add(1, Ordering::SeqCst);
            async { Ok::<(), io::Error>(()) }
        })
        .await
        .expect_err("无底层网络必须 fail-closed");
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        assert!(err.to_string().contains("NoUnderlyingNetwork"));
        assert!(err.to_string().contains("relay_egress_blocked"));

        let ok = FakeProvider {
            outcome: ProtectOutcome::Protected(NetworkHandle(42)),
            calls: AtomicUsize::new(0),
        };
        let seen = AtomicUsize::new(0);
        guard_before_dial(Some(&ok), Some(&ok), 9, |handle| {
            seen.store(handle.expect("成功后必须传递底层 Network 句柄").0 as usize, Ordering::SeqCst);
            async { Ok::<(), io::Error>(()) }
        })
        .await
        .expect("保护成功应允许拨号");
        assert_eq!(seen.load(Ordering::SeqCst), 42);
        assert!(ok.calls.load(Ordering::SeqCst) > 0);
    }

    // covers: R292 F292-2
    #[test]
    fn vpn_fake_dns_is_rejected_and_physical_dns_or_cache_or_literal_wins() {
        assert!(is_vpn_fake_dns("198.18.0.2".parse().unwrap()));
        assert!(!is_vpn_fake_dns("198.19.255.1".parse().unwrap()));
        assert!(!is_vpn_fake_dns("10.0.0.2".parse().unwrap()));
        let fake: IpAddr = "198.18.0.2".parse().unwrap();
        let physical: IpAddr = "10.1.1.1".parse().unwrap();
        // 活跃 DNS 是 VPN 假地址、物理 DNS 可用：选物理 DNS，绝不查询假 DNS。
        let facts = DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![physical],
            physical_dns_reachable: true,
            vpn_running: true,
            ..Default::default()
        };
        let plan = plan_relay_dns(&facts);
        assert_eq!(plan.resolver_source, "underlying-dns");
        assert_eq!(plan.dns_server, Some(physical));
        assert!(plan.blocked.is_none());
        assert!(plan.ensure_allowed().is_ok());
        // 物理 DNS 不可达但有 ≤300s 缓存：走缓存，不用假 DNS。
        let cached_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let facts = DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![physical],
            physical_dns_reachable: false,
            cached_ip: Some(cached_ip),
            cached_age_ms: Some(12_000),
            vpn_running: true,
            ..Default::default()
        };
        let plan = plan_relay_dns(&facts);
        assert_eq!(plan.resolver_source, "cached-ip");
        assert_eq!(plan.target_ip, Some(cached_ip));
        assert_eq!(plan.ensure_allowed().unwrap().addrs, vec![cached_ip]);
        // IP literal 直接可用，不依赖 DNS。
        let literal: IpAddr = "203.0.113.8".parse().unwrap();
        let plan = plan_relay_dns(&DnsFacts {
            host_is_ip_literal: true,
            literal_ip: Some(literal),
            active_dns: vec![fake],
            vpn_running: true,
            ..Default::default()
        });
        assert_eq!(plan.resolver_source, "ip-literal");
        assert_eq!(plan.target_ip, Some(literal));
        // 物理 DNS 不可达、无缓存/字面量：fail-closed 且拒绝 VPN 假 DNS。
        let facts = DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![physical],
            physical_dns_reachable: false,
            vpn_running: true,
            ..Default::default()
        };
        let plan = plan_relay_dns(&facts);
        assert_eq!(plan.resolver_source, "vpn-rejected");
        let err = plan.ensure_allowed().expect_err("必须 fail-closed");
        assert!(err.contains("relay_egress_blocked") && err.contains("198.18.0.0/16"), "{err}");
        // 只有 VPN DNS 且没有物理 DNS：也不能把 198.18.0.2 当解析器。
        let plan = plan_relay_dns(&DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![fake],
            physical_dns_reachable: true,
            vpn_running: true,
            ..Default::default()
        });
        assert!(plan.ensure_allowed().is_err(), "物理 DNS 列表里的假地址也必须被拒绝");
        // 缓存 TTL ≤300s；网络/代理变更立即失效；拒绝 VPN 源写缓存。
        let mut cache = RelayIpCache::default();
        let real: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(cache.insert("relay.example", real, "underlying-dns", 1_000));
        assert!(cache.get("relay.example", 1_000 + 299_000).is_some());
        assert!(cache.get("relay.example", 1_000 + 301_000).is_none(), "超过 300s 缓存过期");
        assert!(!cache.insert("relay.example", fake, "underlying-dns", 2_000), "VPN 假 IP 不写缓存");
        assert!(!cache.insert("relay.example", real, "vpn-dns", 2_000), "VPN 来源不写缓存");
        cache.insert("relay.example", real, "underlying-dns", 300_000);
        cache.invalidate_all();
        assert!(cache.get("relay.example", 300_001).is_none(), "网络/代理变更立即失效");
    }
}
