//! 节点同机归属与运行时能力标签（R148），本机网段与监听端口自检（R149）。
//!
//! 同机归属和能力标签是节点对自己的说法：不签名、不写进名册，名册版本不变。

use crate::{err, internal, load, save, Node, System, Transport};
use nexus_core_proto::host::{self, HostAffinity};
use nexus_wire::{CtlResponse, ErrorCode, ListenerInfo, LocalNetworkReport, NodeProfile, TunReport, WireError};
use std::io;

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
}

impl HostLabels {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        Ok(Self {
            manual: load::<_, String>(system, KEY_HOST_GROUP)?.filter(|l| host::valid_host_group(l)),
            machine_id: Err("本机没有提供 machine-id（仅 Linux 读取；可用 nexus host-group <标签> 手工设置）".into()),
            anchor: None,
            member_relay: None,
            listeners: Vec::new(),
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
        let tun = self.tun_info().map(|t| TunReport {
            name: t.name,
            net: format!("{}/{}", t.net.0, t.net.1),
            dns: t.dns.to_string(),
        });
        let mut listeners = self.host_labels.borrow().listeners.clone();
        let labels = self.host_labels.borrow();
        if let Some(addr) = &labels.member_relay {
            listeners.push(ListenerInfo { kind: "member_relay".into(), addr: addr.clone(), protocols: vec!["https".into()] });
        }
        if let Some(url) = &labels.anchor {
            listeners.push(ListenerInfo { kind: "anchor".into(), addr: url.clone(), protocols: vec!["https".into()] });
        }
        let mut notes = Vec::new();
        match &tun {
            Some(t) => {
                notes.push(format!(
                    "{} 是 Nexus 自己的完整节点（TUN）网段，{} 是 Nexus 的名字服务：本机上看到这个网段里的地址是 Nexus 分配的，不是 Clash 的 fake-ip。",
                    t.net, t.dns
                ));
                if t.net.starts_with("198.18.") {
                    notes.push(
                        "198.18.0.0/16 也是 Clash/Mihomo fake-ip 的常见默认网段：同时运行它们的 TUN 时会冲突，用 daemon --tun-net 给 Nexus 换一个网段。"
                            .into(),
                    );
                }
            }
            None => notes.push(
                "本机没有启用完整节点（TUN）：Nexus 在本机没有分配 198.18.x.x 地址；若看到 198.18.x.x，来自别的程序（例如 Clash 的 fake-ip）。启用时默认网段 198.18.0.0/16，名字服务 198.18.0.2。"
                    .into(),
            ),
        }
        if !listeners.iter().any(|l| l.kind == "unified_entry") {
            notes.push("没有开统一入口（daemon --proxy 127.0.0.1:<端口>，SOCKS5 与 HTTP 代理同一端口）。".into());
        }
        LocalNetworkReport { tun, listeners, notes }
    }
}
