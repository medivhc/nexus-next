//! 节点同机归属与运行时能力标签（R148），本机网段与监听端口自检（R149）。
//!
//! 同机归属和能力标签是节点对自己的说法：不签名、不写进名册，名册版本不变。

use crate::{err, internal, load, save, Node, System, Transport};
use nexus_core_proto::host::{self, HostAffinity};
use nexus_wire::{CtlResponse, ErrorCode, ListenerInfo, LocalNetworkReport, NetConflict, NodeProfile, TunReport, WireError};
use std::io;
use std::net::Ipv4Addr;

const KEY_HOST_GROUP: &str = "host-group-v1";

/// 本机的同机归属来源与常驻程序报告的入口。
pub(crate) struct HostLabels {
    /// 用户设置的同机标签（保存在数据目录）。
    manual: Option<String>,
    /// 本机的 machine-id（只在内存里，不离开本机）；`None` 时说明原因。
    machine_id: Result<String, String>,
    /// 锚点地址（`daemon --anchor/--anchor-dev`）。
    anchor: Option<String>,
    /// 成员中继的监听地址（`daemon --serve-relay`）。
    member_relay: Option<String>,
    /// 常驻程序实际监听的入口。
    listeners: Vec<ListenerInfo>,
    /// 读系统 IPv4 路由表（接口名、目的网段、前缀）；只有真实常驻程序提供。
    routes: Option<RouteSource>,
    /// 常驻程序的启动参数摘要与待重启标记（R154）；只有命令行启动的常驻程序提供。
    launch: Option<LaunchSource>,
}

/// 生成启动参数摘要的函数（R154）：每次读取时调用，待重启标记按当时的安装记录与可执行文件判断。
pub type LaunchSource = Box<dyn Fn() -> nexus_wire::management::DaemonLaunch>;

/// 读系统 IPv4 路由表的函数。
pub type RouteSource = Box<dyn Fn() -> Vec<(String, Ipv4Addr, u8)>>;

impl HostLabels {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        Ok(Self {
            manual: load::<_, String>(system, KEY_HOST_GROUP)?.filter(|l| host::valid_host_group(l)),
            machine_id: Err("本机没有提供 machine-id（仅 Linux 读取；可用 nexus host-group <标签> 手工设置）".into()),
            anchor: None,
            member_relay: None,
            listeners: Vec::new(),
            routes: None,
            launch: None,
        })
    }
}

impl<T: Transport, S: System> Node<T, S> {
    /// 常驻程序读到的 machine-id（Linux 的 /etc/machine-id）；读不到时给出原因。原始值不会发给别的设备。
    pub fn set_machine_id(&self, machine_id: Result<String, String>) {
        self.host_labels.borrow_mut().machine_id = machine_id.and_then(|m| {
            let m = m.trim().to_string();
            if m.is_empty() { Err("machine-id 为空".to_string()) } else { Ok(m) }
        });
    }

    /// 本机作为锚点运行（`daemon --anchor/--anchor-dev`）。
    pub fn mark_anchor(&self, url: &str) {
        self.host_labels.borrow_mut().anchor = Some(url.to_string());
    }

    /// 本机提供成员中继（`daemon --serve-relay`）。
    pub fn mark_member_relay(&self, addr: &str) {
        self.host_labels.borrow_mut().member_relay = Some(addr.to_string());
    }

    /// 常驻程序提供读系统路由表的办法（R149：检查与 Nexus 网段重叠的路由）。
    pub fn set_route_source(&self, routes: RouteSource) {
        self.host_labels.borrow_mut().routes = Some(routes);
    }

    /// 常驻程序提供启动参数摘要（R154：R124 只读状态的 runtime 视图）。
    pub fn set_launch_source(&self, launch: LaunchSource) {
        self.host_labels.borrow_mut().launch = Some(launch);
    }

    /// 启动参数摘要；没有提供时为 `None`（例如 Android 应用内运行、测试用的内存后端）。
    pub(crate) fn daemon_launch(&self) -> Option<nexus_wire::management::DaemonLaunch> {
        self.host_labels.borrow().launch.as_ref().map(|f| f())
    }

    /// 常驻程序报告一个实际在监听的入口（R149）。
    pub fn add_listener(&self, kind: &str, addr: &str, protocols: &[&str]) {
        self.host_labels.borrow_mut().listeners.push(ListenerInfo {
            kind: kind.to_string(),
            addr: addr.to_string(),
            protocols: protocols.iter().map(|p| p.to_string()).collect(),
        });
    }

    /// 本机的同机归属：手工标签 > machine-id 加盐摘要 > 未知。
    fn host_affinity(&self) -> HostAffinity {
        let labels = self.host_labels.borrow();
        if let Some(label) = &labels.manual {
            return HostAffinity::Manual(label.clone());
        }
        match &labels.machine_id {
            Err(reason) => HostAffinity::Unknown { reason: reason.clone() },
            Ok(mid) => match &self.trust.borrow().root {
                None => HostAffinity::Unknown { reason: "还没有加入网络：machine-id 摘要以网络根公钥加盐".into() },
                Some(root) => HostAffinity::Machine(host::machine_host_id(root, mid)),
            },
        }
    }

    /// 按本机实际开启的功能推导的能力标签。
    fn runtime_capabilities(&self) -> Vec<String> {
        let labels = self.host_labels.borrow();
        let mut caps = Vec::new();
        if labels.anchor.is_some() {
            caps.push(host::CAP_ANCHOR);
        }
        if labels.member_relay.is_some() {
            caps.push(host::CAP_RELAY);
        }
        if self.connectivity.borrow().gateway {
            caps.push(host::CAP_GATEWAY);
        }
        if self.drive_state.borrow().serving {
            caps.push(host::CAP_STORAGE);
        }
        if self.exit_enabled.get() {
            caps.push(host::CAP_EXIT);
        }
        caps.into_iter().map(str::to_string).collect()
    }

    /// 本节点此刻的自述补充（R148）。
    pub fn node_profile(&self) -> NodeProfile {
        NodeProfile {
            node_id: self.me(),
            host: self.host_affinity(),
            capabilities: self.runtime_capabilities(),
            observed_at: self.system.now(),
        }
    }

    /// 常驻程序启动参数 `--host-group`：与 `nexus host-group <标签>` 相同（保存）。
    pub fn set_host_group(&self, label: &str) -> Result<(), WireError> {
        self.ctl_host_group_set(Some(label.to_string())).map(|_| ())
    }

    pub(crate) fn ctl_host_group_set(&self, label: Option<String>) -> Result<CtlResponse, WireError> {
        match &label {
            Some(l) if !host::valid_host_group(l) => {
                return Err(err(
                    ErrorCode::InvalidInput,
                    format!("同机标签 {l:?} 不合法：1–{} 个字符，只能用字母、数字、-、_ 和 .", host::HOST_GROUP_MAX),
                ));
            }
            Some(l) => save(&self.system, KEY_HOST_GROUP, l).map_err(internal)?,
            None => self.system.store_delete(KEY_HOST_GROUP).map_err(internal)?,
        }
        self.host_labels.borrow_mut().manual = label;
        Ok(CtlResponse::NodeProfile(self.node_profile()))
    }

    /// 本机网段与监听端口自检（R149）。
    pub(crate) fn local_network(&self) -> LocalNetworkReport {
        let info = self.tun_info();
        let tun = info.as_ref().map(|t| TunReport {
            name: t.name.clone(),
            net: format!("{}/{}", t.net.0, t.net.1),
            dns: t.dns.to_string(),
        });
        let mut listeners = self.host_labels.borrow().listeners.clone();
        {
            let labels = self.host_labels.borrow();
            if let Some(addr) = &labels.member_relay {
                listeners.push(ListenerInfo { kind: "member_relay".into(), addr: addr.clone(), protocols: vec!["http".into(), "relay".into()] });
            }
            if let Some(url) = &labels.anchor {
                let scheme = url.split("://").next().unwrap_or("https").to_string();
                listeners.push(ListenerInfo { kind: "anchor".into(), addr: url.clone(), protocols: vec![scheme, "relay".into(), "page".into()] });
            }
        }
        // 与 Nexus 网段重叠的其他接口和路由：启用时比本机网段，未启用时比默认网段 198.18.0.0/16。
        let (net, own_iface) = match &info {
            Some(t) => (t.net, Some(t.name.as_str())),
            None => ((Ipv4Addr::new(198, 18, 0, 0), 16), None),
        };
        let mut conflicts = Vec::new();
        let overrides = self.metered.borrow().clone();
        for iface in self.transport.interfaces(&overrides) {
            if Some(iface.name.as_str()) == own_iface {
                continue;
            }
            for addr in &iface.addrs {
                if let Ok(ip) = addr.parse::<Ipv4Addr>() {
                    if overlaps((ip, 32), net) {
                        conflicts.push(NetConflict { source: "interface".into(), iface: iface.name.clone(), net: format!("{ip}") });
                    }
                }
            }
        }
        let routes = self.host_labels.borrow().routes.as_ref().map(|f| f()).unwrap_or_default();
        for (iface, dest, prefix) in routes {
            if Some(iface.as_str()) == own_iface || prefix == 0 {
                continue;
            }
            if overlaps((dest, prefix), net) {
                conflicts.push(NetConflict { source: "route".into(), iface, net: format!("{dest}/{prefix}") });
            }
        }
        let mut notes = vec![format!(
            "198.18.x.x 是 Nexus 完整节点（TUN）的默认网段（{DEFAULT_TUN_NET}，名字服务 {DEFAULT_TUN_DNS}），由 Nexus 分配时不是 Clash fake-ip；Clash/Mihomo 的 fake-ip 默认也在 198.18.0.0/15，两者同时开 TUN 会冲突。"
        )];
        match &tun {
            Some(t) => notes.push(format!(
                "本机已启用完整节点：网卡 {}，网段 {}，名字服务 {}。本机上这个网段里的地址都是 Nexus 分配的。",
                t.name, t.net, t.dns
            )),
            None => notes.push("本机没有启用完整节点（TUN）：此刻本机上出现的 198.18.x.x 不是 Nexus 分配的。".into()),
        }
        if !conflicts.is_empty() {
            let who: Vec<String> = conflicts.iter().map(|c| format!("{} {}", c.iface, c.net)).collect();
            notes.push(format!(
                "系统里有别的接口或路由占用了 {}/{}：{}（常见于 Clash/Mihomo 的 TUN）。{}",
                net.0,
                net.1,
                who.join("、"),
                if tun.is_some() { "与 Nexus 的网段重叠，用 daemon --tun-net 换一个网段" } else { "以后启用完整节点时用 daemon --tun-net 换一个网段" }
            ));
        }
        if !listeners.iter().any(|l| l.kind == "unified_entry") {
            notes.push("没有开统一入口（daemon --proxy 127.0.0.1:<端口>，SOCKS5 与 HTTP 代理同一端口）。".into());
        }
        LocalNetworkReport { tun, listeners, notes, conflicts }
    }
}

const DEFAULT_TUN_NET: &str = "198.18.0.0/16";
const DEFAULT_TUN_DNS: &str = "198.18.0.2";

/// 两个 IPv4 网段是否重叠（一个包含另一个）。
fn overlaps(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let p = a.1.min(b.1).min(32);
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p as u32) };
    u32::from(a.0) & mask == u32::from(b.0) & mask
}

#[cfg(test)]
mod tests {
    use super::overlaps;
    use std::net::Ipv4Addr;

    #[test]
    fn ipv4_overlap() {
        let n = |a: [u8; 4], p| (Ipv4Addr::from(a), p);
        assert!(overlaps(n([198, 18, 0, 0], 15), n([198, 18, 0, 0], 16)));
        assert!(overlaps(n([198, 19, 255, 1], 32), n([198, 18, 0, 0], 15)));
        assert!(!overlaps(n([198, 19, 0, 1], 32), n([198, 18, 0, 0], 16)));
        assert!(!overlaps(n([10, 0, 0, 0], 8), n([198, 18, 0, 0], 16)));
    }
}
