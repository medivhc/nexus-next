//! 本机的网络接口，以及哪些按流量计费（M5.2）。
//!
//! 自动识别（Linux、Android）：蜂窝网络的设备（`DEVTYPE=wwan`、原始 IP 类型的接口）和常见的蜂窝、
//! USB 网络共享接口名（`wwan`、`rmnet`、`ccmni`、`usb`、`rndis`）。用户可以按接口名手动覆盖。
//!
//! Android（M11.4）：系统知道每个网络是否计费（`NET_CAPABILITY_NOT_METERED`，包括计费的 Wi-Fi 热点），
//! 应用把它经 [`set_system_networks`] 交过来；系统报告过的接口按系统的结果，其余的仍按名字和设备类型识别。

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// 系统报告的网络：接口名 → 是否计费。`None`：系统没有报告（Linux）。
static SYSTEM: Mutex<Option<BTreeMap<String, bool>>> = Mutex::new(None);

/// 系统（Android 的 ConnectivityManager）报告的当前网络：接口名和是否计费。每次网络变化时整体替换。
pub fn set_system_networks(list: impl IntoIterator<Item = (String, bool)>) {
    let map = list.into_iter().collect();
    *SYSTEM.lock().unwrap_or_else(|e| e.into_inner()) = Some(map);
}

/// 自动识别的结果：系统报告过这个接口就按系统的，否则按名字和设备类型。
fn auto_metered(name: &str, system: Option<&BTreeMap<String, bool>>) -> bool {
    match system.and_then(|s| s.get(name)) {
        Some(&m) => m,
        None => looks_metered(name),
    }
}

/// 一个接口：名字、地址（含前缀长度）、自动识别的结果。
pub(crate) struct Iface {
    pub name: String,
    pub addrs: Vec<IpAddr>,
    /// 每个地址所在网段的前缀长度，与 `addrs` 一一对应；读不到掩码时是主机路由（/32、/128）。
    pub prefixes: Vec<u8>,
    pub auto_metered: bool,
    /// 虚拟网卡（TUN/TAP、WireGuard 等，R189）：上面的地址是隧道另一端的转发，不是真直连。
    pub virtual_iface: bool,
    /// 点对点接口的对端地址（主机路由隧道如 Tailscale/WireGuard 的 /32 配置靠它识别对端）。
    pub dst_addrs: Vec<IpAddr>,
}

/// 现在启用的、不是回环的接口（按名字排序）。
pub(crate) fn scan() -> Vec<Iface> {
    #[cfg_attr(not(any(target_os = "linux", target_os = "android", target_os = "macos")), allow(unused_mut))]
    let mut by_name: BTreeMap<String, Vec<(IpAddr, u8)>> = BTreeMap::new();
    let mut dst_by_name: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    if let Ok(list) = nix::ifaddrs::getifaddrs() {
        use nix::net::if_::InterfaceFlags;
        for ifa in list {
            if !ifa.flags.contains(InterfaceFlags::IFF_UP) || ifa.flags.contains(InterfaceFlags::IFF_LOOPBACK) {
                continue;
            }
            let Some(addr) = ifa.address else { continue };
            let (ip, host_prefix) = if let Some(a) = addr.as_sockaddr_in() {
                (IpAddr::V4(a.ip()), 32u8)
            } else if let Some(a) = addr.as_sockaddr_in6() {
                (IpAddr::V6(a.ip()), 128u8)
            } else {
                continue;
            };
            let prefix = ifa
                .netmask
                .and_then(|m| {
                    if let Some(a) = m.as_sockaddr_in() {
                        Some(u32::from(a.ip()).count_ones() as u8)
                    } else {
                        m.as_sockaddr_in6().map(|a| u128::from(a.ip()).count_ones() as u8)
                    }
                })
                .unwrap_or(host_prefix);
            if let Some(dst) = ifa.destination.and_then(|d| {
                d.as_sockaddr_in().map(|a| IpAddr::V4(a.ip())).or_else(|| d.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
            }) {
                dst_by_name.entry(ifa.interface_name.clone()).or_default().push(dst);
            }
            by_name.entry(ifa.interface_name).or_default().push((ip, prefix));
        }
    }
    let system = SYSTEM.lock().unwrap_or_else(|e| e.into_inner()).clone();
    by_name
        .into_iter()
        .map(|(name, nets)| {
            let auto_metered = auto_metered(&name, system.as_ref());
            let virtual_iface = looks_virtual(&name);
            let (addrs, prefixes) = nets.into_iter().unzip();
            let dst_addrs = dst_by_name.remove(&name).unwrap_or_default();
            Iface { name, addrs, prefixes, auto_metered, virtual_iface, dst_addrs }
        })
        .collect()
}

/// 按接口名和系统信息判断是不是按流量计费的网络。
pub(crate) fn looks_metered(name: &str) -> bool {
    const PREFIXES: [&str; 6] = ["wwan", "ww", "rmnet", "ccmni", "usb", "rndis"];
    if PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    // I-5：Android 上 SELinux 拒绝读取 sysfs_net，且系统网络计费状态已由 ConnectivityManager 通过 set_system_networks 提供，
    // 跳过 /sys/class/net 读取以消除每 5 秒一次的 avc: denied 日志刷屏。
    #[cfg(target_os = "android")]
    {
        false
    }
    #[cfg(not(target_os = "android"))]
    {
        let sys = format!("/sys/class/net/{name}");
        if std::fs::read_to_string(format!("{sys}/uevent")).is_ok_and(|u| u.lines().any(|l| l.trim() == "DEVTYPE=wwan")) {
            return true;
        }
        // ARPHRD_RAWIP（519）：蜂窝调制解调器的原始 IP 接口。
        std::fs::read_to_string(format!("{sys}/type")).is_ok_and(|t| t.trim() == "519")
    }
}

/// 是不是虚拟网卡（R189）：TUN/TAP、WireGuard 及同类隧道接口。上面的地址经隧道转发
/// （EasyTier、Tailscale、ZeroTier 等），延迟和丢包与中继同级，不算真直连。
/// 只认确凿的虚拟接口；判不准一律当物理网卡（宁可误留，不可误杀真直连）。
/// 按接口类型判、不按地址段判：物理网卡上的私网地址是真直连，照常保留。
pub(crate) fn looks_virtual(name: &str) -> bool {
    // 常见隧道接口名：Linux 的 tun/tap/wg、macOS 的 utun、ZeroTier 的 zt…、PPP、IPsec。
    const PREFIXES: [&str; 11] = ["tun", "tap", "wg", "utun", "zt", "tailscale", "ppp", "ipsec", "easytier", "gif", "stf"];
    if PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    // Android 同 looks_metered：不读 sysfs，避免 SELinux 拒绝日志刷屏；名字已覆盖 tun0。
    #[cfg(target_os = "android")]
    {
        false
    }
    #[cfg(not(target_os = "android"))]
    {
        let sys = format!("/sys/class/net/{name}");
        // TUN/TAP 驱动暴露 tun_flags；WireGuard 等在 uevent 里报 DEVTYPE。
        if std::path::Path::new(&format!("{sys}/tun_flags")).exists() {
            return true;
        }
        std::fs::read_to_string(format!("{sys}/uevent")).is_ok_and(|u| {
            u.lines().any(|l| matches!(l.trim(), "DEVTYPE=tun" | "DEVTYPE=wireguard" | "DEVTYPE=ipip" | "DEVTYPE=gre" | "DEVTYPE=sit" | "DEVTYPE=vti" | "DEVTYPE=vxlan" | "DEVTYPE=xfrm"))
        })
    }
}

/// 本机虚拟网卡上的网段（地址、前缀长度）：接口网段、点对点对端地址，
/// 以及经虚拟接口的系统路由（Linux）。主机路由隧道（Tailscale/WireGuard 的 /32）
/// 靠后两项才能识别对端地址。
pub(crate) fn virtual_nets(ifaces: &[Iface]) -> Vec<(IpAddr, u8)> {
    let mut nets: Vec<(IpAddr, u8)> = ifaces
        .iter()
        .filter(|i| i.virtual_iface)
        .flat_map(|i| {
            i.addrs
                .iter()
                .copied()
                .zip(i.prefixes.iter().copied())
                .chain(i.dst_addrs.iter().map(|d| (*d, if d.is_ipv4() { 32 } else { 128 })))
        })
        .collect();
    #[cfg(target_os = "linux")]
    {
        let names: Vec<&str> = ifaces.iter().filter(|i| i.virtual_iface).map(|i| i.name.as_str()).collect();
        if !names.is_empty() {
            if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
                nets.extend(parse_routes(&text, &names));
            }
        }
    }
    nets
}

/// 解析 /proc/net/route 里经指定接口的 IPv4 路由网段（纯函数，可测）。
#[cfg(any(target_os = "linux", test))]
fn parse_routes(text: &str, ifaces: &[&str]) -> Vec<(IpAddr, u8)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if !ifaces.contains(&f.first().copied()?) {
                return None;
            }
            let dest = u32::from_str_radix(f.get(1)?, 16).ok()?;
            let mask = u32::from_str_radix(f.get(7)?, 16).ok()?;
            // 内核把网络字节序的地址当作本机整数打印：按本机字节序还原成字节就是地址。
            Some((IpAddr::V4(std::net::Ipv4Addr::from(dest.to_ne_bytes())), mask.count_ones() as u8))
        })
        .collect()
}

/// 本机虚拟网卡上的地址（通告时精确剥掉，不按网段，免得误剥重叠网段里的物理地址）。
pub(crate) fn own_virtual_addrs(ifaces: &[Iface]) -> Vec<IpAddr> {
    ifaces.iter().filter(|i| i.virtual_iface).flat_map(|i| i.addrs.iter().copied()).collect()
}

/// `ip` 是否落在本机某个虚拟网段里（即经隧道才够得着）。
/// 过宽或特殊的网段不参与判定（保守保留）：/0 默认路由、链路本地网段。
pub(crate) fn in_virtual_net(ip: IpAddr, nets: &[(IpAddr, u8)]) -> bool {
    nets.iter().any(|&(net, prefix)| {
        if prefix == 0 {
            return false;
        }
        let link_local_net = match net {
            IpAddr::V4(n) => n.octets()[0] == 169 && n.octets()[1] == 254,
            IpAddr::V6(n) => (n.segments()[0] & 0xffc0) == 0xfe80,
        };
        !link_local_net && in_subnet(ip, net, prefix)
    })
}

fn in_subnet(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix == 0 {
                return true;
            }
            let shift = 32 - u32::from(prefix.min(32));
            (u32::from(ip) >> shift) == (u32::from(net) >> shift)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            if prefix == 0 {
                return true;
            }
            let shift = 128 - u32::from(prefix.min(128));
            (u128::from(ip) >> shift) == (u128::from(net) >> shift)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{auto_metered, in_virtual_net, looks_metered, looks_virtual, own_virtual_addrs, parse_routes, virtual_nets, Iface};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    // covers: R88
    #[test]
    fn the_system_report_wins_over_names() {
        // Android：计费的 Wi-Fi 热点（名字看不出来）按系统的结果计费；系统说不计费的蜂窝网络（不限流量的套餐）不计费。
        let system: BTreeMap<String, bool> = [("wlan0".to_string(), true), ("rmnet_data0".to_string(), false)].into();
        assert!(auto_metered("wlan0", Some(&system)));
        assert!(!auto_metered("rmnet_data0", Some(&system)));
        // 系统没有报告的接口（例如 USB 网络共享）仍按名字识别。
        assert!(auto_metered("rndis0", Some(&system)));
        assert!(!auto_metered("eth0", Some(&system)));
        // 没有系统报告（Linux）：和原来一样。
        assert!(!auto_metered("wlan0", None));
        assert!(auto_metered("rmnet_data0", None));
    }

    #[test]
    fn cellular_and_tethering_names_are_metered() {
        for n in ["wwan0", "wwp0s20f0u2i12", "rmnet_data0", "ccmni1", "usb0", "rndis0"] {
            assert!(looks_metered(n), "{n}");
        }
        for n in ["eth0", "wlan0", "enp3s0", "wlp2s0", "docker0"] {
            assert!(!looks_metered(n), "{n}");
        }
    }

    // covers: R189
    #[test]
    fn tunnel_names_are_virtual_and_physical_names_are_not() {
        for n in ["tun0", "tap0", "wg0", "utun3", "ztabc123", "tailscale0", "ppp0"] {
            assert!(looks_virtual(n), "{n}");
        }
        // 物理网卡（含私网地址的局域网口）与判不准的接口一律保留。
        for n in ["eth0", "wlan0", "enp3s0", "wlp2s0", "en0", "docker0", "br0", "bond0"] {
            assert!(!looks_virtual(n), "{n}");
        }
    }

    // covers: R189
    #[test]
    fn virtual_nets_cover_only_virtual_interfaces() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let ifaces = vec![
            Iface { name: "eth0".into(), addrs: vec![ip("192.168.1.10")], prefixes: vec![24], auto_metered: false, virtual_iface: false, dst_addrs: vec![] },
            Iface { name: "tun0".into(), addrs: vec![ip("10.144.144.133")], prefixes: vec![24], auto_metered: false, virtual_iface: true, dst_addrs: vec![] },
        ];
        let nets = virtual_nets(&ifaces);
        // EasyTier 网段里的对端经隧道才够得着；同局域网的物理地址不算虚拟。
        assert!(in_virtual_net(ip("10.144.144.11"), &nets));
        assert!(!in_virtual_net(ip("192.168.1.20"), &nets));
        assert!(!in_virtual_net(ip("10.144.145.11"), &nets));
        assert!(!in_virtual_net(ip("2001:db8::1"), &nets));
        // 通告侧精确匹配本机虚拟地址，不连带物理地址。
        assert_eq!(own_virtual_addrs(&ifaces), vec![ip("10.144.144.133")]);
    }

    // covers: R189
    #[test]
    fn host_route_tunnels_and_overbroad_nets() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Tailscale 式 /32：靠点对点对端地址识别。
        let ifaces = vec![Iface {
            name: "tailscale0".into(),
            addrs: vec![ip("100.101.102.103")],
            prefixes: vec![32],
            auto_metered: false,
            virtual_iface: true,
            dst_addrs: vec![ip("100.104.105.106")],
        }];
        let nets = virtual_nets(&ifaces);
        assert!(in_virtual_net(ip("100.104.105.106"), &nets));
        // 过宽/链路本地网段不参与判定，保守保留真直连。
        assert!(!in_virtual_net(ip("192.168.1.20"), &[(ip("0.0.0.0"), 0)]));
        assert!(!in_virtual_net(ip("fe80::2"), &[(ip("fe80::1"), 64)]));
        assert!(!in_virtual_net(ip("169.254.1.2"), &[(ip("169.254.1.1"), 16)]));
        // 经虚拟接口的系统路由（WireGuard AllowedIPs）补上对端网段。
        let route_text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            wg0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        let routes = parse_routes(route_text, &["wg0"]);
        assert_eq!(routes, vec![(ip("192.168.0.0"), 24)]);
        assert!(in_virtual_net(ip("192.168.0.9"), &routes));
    }

    // covers: R295 F295-1
    #[test]
    fn r295_easytier_tun_is_classified_virtual_and_stripped() {
        assert!(looks_virtual("easytier0"), "EasyTier tun 名必须判为虚拟网卡");
        assert!(looks_virtual("tun0"));
        assert!(!looks_virtual("eth0"));
        let ifaces = vec![Iface {
            name: "easytier0".into(),
            addrs: vec!["10.144.144.11".parse().unwrap()],
            prefixes: vec![24],
            auto_metered: false,
            virtual_iface: true,
            dst_addrs: vec![],
        }];
        assert_eq!(own_virtual_addrs(&ifaces), vec!["10.144.144.11".parse::<std::net::IpAddr>().unwrap()]);
        let nets = virtual_nets(&ifaces);
        assert!(in_virtual_net("10.144.144.11".parse().unwrap(), &nets));
    }

}
