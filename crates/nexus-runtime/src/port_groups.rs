//! 设备级地址与多端口服务组（R159）。
//!
//! 发布方：`nexus publish <组> --ports …` 把本机的一组端口登记成一个组；别的设备按 `svc.connect@<设备>/svc/<组>`
//! 授权连到组里的端口（目标端口原样保留），组外端口一律拒绝。
//! 使用方：`<设备>.internal:<端口>` 按端口选组（向发布方问一次对自己开放的组，短暂缓存），再请发布方按组和端口判定。

use super::{
    err, internal, load, principal_may, save, valid_segment, AgentCredential, FlowTrace, Node, OpenError, ProxyFail, Upstream,
};
use crate::proxy_udp::UdpOutbound;
use nexus_core_proto::authz::{Action, Principal};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::roster::{Device, Roster};
use nexus_core_proto::NodeId;
use nexus_fabric::{Connection, Transport};
use nexus_net_core::port_group::{self, PortProto, PortRange};
use nexus_sys::System;
use nexus_wire::{ErrorCode, Request, Response, RouteExplanation, ServiceGroupInfo, WireError};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

const KEY_SERVICE_GROUPS: &str = "service_groups";
/// 使用方缓存对方开放的组这么久（毫秒）。缓存只用来选组和解释，放行仍由发布方判定。
const GROUP_CACHE_MS: u64 = 10_000;
/// 端口不在缓存的组里时，缓存至少这么旧才重新问一次（毫秒），避免组外端口的连接反复打扰对方。
const GROUP_REFRESH_MIN_MS: u64 = 1_000;

/// 本机发布的一个端口组。`host` 只留在本机。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PublishedGroup {
    pub(crate) name: String,
    pub(crate) host: IpAddr,
    pub(crate) ports: Vec<PortRange>,
}

impl PublishedGroup {
    fn info(&self) -> ServiceGroupInfo {
        ServiceGroupInfo { name: self.name.clone(), ports: self.ports.clone() }
    }
}

pub(crate) struct GroupState {
    published: RefCell<Vec<PublishedGroup>>,
    /// 设备 → (问到的时间, 对本机开放的组)。
    seen: RefCell<HashMap<NodeId, (u64, Vec<ServiceGroupInfo>)>>,
}

impl GroupState {
    pub(crate) fn load<S: System>(system: &S) -> std::io::Result<Self> {
        let published = load::<_, Vec<PublishedGroup>>(system, KEY_SERVICE_GROUPS)?.unwrap_or_default();
        Ok(Self { published: RefCell::new(published), seen: RefCell::default() })
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.published.borrow().iter().any(|g| g.name == name)
    }
}

/// 端口组请求需要的授权：`svc.connect@<设备>/svc/<组>`，与同名服务共用名字空间。
pub(crate) fn group_action(name: &str, node: &str) -> Result<Action, WireError> {
    if !valid_segment(name) {
        return Err(err(ErrorCode::InvalidInput, format!("端口组名 {name:?} 不合法：只能用字母、数字、- 和 _")));
    }
    Ok(Action {
        capability: Capability::parse("svc.connect").expect("内置能力名合法"),
        resource: ResourcePath::parse(&format!("{node}/svc/{name}")).map_err(|_| internal("本机不在名册里"))?,
    })
}

/// 在一组组里找包含 `proto`/`port` 的那个。
pub(crate) fn group_for(groups: &[ServiceGroupInfo], proto: PortProto, port: u16) -> Option<&str> {
    groups.iter().find(|g| port_group::contains(&g.ports, proto, port)).map(|g| g.name.as_str())
}

fn describe(groups: &[ServiceGroupInfo]) -> String {
    if groups.is_empty() {
        return "没有对本机开放的端口组".into();
    }
    groups.iter().map(|g| format!("{}（{}）", g.name, port_group::format_ports(&g.ports))).collect::<Vec<_>>().join("；")
}

fn old_peer(device: &str) -> String {
    format!("{device} 的版本较旧，不支持多端口服务组（设备地址 {device}.internal）：请升级 {device}")
}

impl<T: Transport, S: System> Node<T, S> {
    // ------------------------------------------------------------ 发布方

    pub(crate) fn publish_group(&self, name: String, host: IpAddr, mut ports: Vec<PortRange>) -> Result<String, WireError> {
        let me = self.my_name()?;
        if !valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("端口组名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        port_group::validate(&mut ports).map_err(|m| err(ErrorCode::InvalidInput, m))?;
        if host.is_unspecified() || host.is_multicast() {
            return Err(err(ErrorCode::InvalidInput, format!("--host 要是一个具体的本机地址：{host}")));
        }
        if self.services.borrow().iter().any(|s| s.name == name) {
            return Err(err(ErrorCode::InvalidInput, format!("已经有叫 {name} 的服务：端口组和服务不能重名")));
        }
        let mut published = self.port_groups.published.borrow_mut();
        if published.iter().any(|g| g.name == name) {
            return Err(err(ErrorCode::InvalidInput, format!("端口组 {name} 已经发布了")));
        }
        for g in published.iter() {
            if let Some((a, b)) = port_group::first_overlap(&ports, &g.ports) {
                return Err(err(ErrorCode::InvalidInput, format!("端口 {a} 和已发布的端口组 {} 的 {b} 重叠：一个端口只能属于一个组", g.name)));
            }
        }
        let mut next = published.clone();
        next.push(PublishedGroup { name: name.clone(), host, ports });
        save(&self.system, KEY_SERVICE_GROUPS, &next).map_err(internal)?;
        *published = next;
        Ok(format!("{me}/{name}"))
    }

    /// 撤销一个端口组；没有这个组时返回 `false`。
    pub(crate) fn unpublish_group(&self, name: &str) -> Result<bool, WireError> {
        let mut published = self.port_groups.published.borrow_mut();
        if !published.iter().any(|g| g.name == name) {
            return Ok(false);
        }
        let next: Vec<_> = published.iter().filter(|g| g.name != name).cloned().collect();
        save(&self.system, KEY_SERVICE_GROUPS, &next).map_err(internal)?;
        *published = next;
        Ok(true)
    }

    /// 本机发布的组中，`may` 允许连接的那些。
    pub(crate) fn group_list(&self, me: &str, may: impl Fn(&Action) -> bool) -> Vec<ServiceGroupInfo> {
        self.port_groups
            .published
            .borrow()
            .iter()
            .filter(|g| group_action(&g.name, me).is_ok_and(|a| may(&a)))
            .map(PublishedGroup::info)
            .collect()
    }

    /// 发布方判定（已通过授权）：组里有这个协议和端口时给出本机目标地址。
    pub(crate) fn group_target(&self, me: &str, name: &str, proto: PortProto, port: u16) -> Result<SocketAddr, WireError> {
        let published = self.port_groups.published.borrow();
        let Some(g) = published.iter().find(|g| g.name == name) else {
            if self.services.borrow().iter().any(|s| s.name == name) {
                return Err(err(ErrorCode::InvalidInput, format!("{me} 上的 {name} 是普通服务，不是端口组：按 {name}.{me}.internal 访问")));
            }
            return Err(err(ErrorCode::NotFound, format!("{me} 上没有发布端口组 {name}")));
        };
        if !port_group::contains(&g.ports, proto, port) {
            return Err(err(
                ErrorCode::NotFound,
                format!("{me} 的端口组 {name} 没有发布 {port}/{proto}（已发布：{}）", port_group::format_ports(&g.ports)),
            ));
        }
        Ok(SocketAddr::new(g.host, port))
    }

    /// 发布方：处理端口组请求（已通过授权）。`None` 表示不是端口组请求。
    pub(crate) fn dispatch_group(&self, me: &str, roster: &Roster, principal: &Principal, body: &Request) -> Option<Result<GroupDispatch, Response>> {
        Some(match body {
            Request::SvcGroups => Err(Response::SvcGroups(self.group_list(me, |a| principal_may(roster, principal, a)))),
            Request::SvcGroupConnect { name, port } => match self.group_target(me, name, PortProto::Tcp, *port) {
                Ok(addr) => Ok(GroupDispatch::Pipe { addr, name: name.clone() }),
                Err(e) => Err(Response::Error(e)),
            },
            Request::SvcGroupDatagram { name, port } => match self.group_target(me, name, PortProto::Udp, *port) {
                Ok(addr) => Ok(GroupDispatch::Datagram { addr, name: name.clone() }),
                Err(e) => Err(Response::Error(e)),
            },
            _ => return None,
        })
    }

    // ------------------------------------------------------------ 使用方

    /// 设备上对本机开放的组。本机的组全部可见；别的设备的先看缓存（`fresh_ms` 内问过就不再问）。
    async fn device_groups(&self, device: &Device, agent: Option<&AgentCredential>, fresh_ms: u64) -> Result<Vec<ServiceGroupInfo>, WireError> {
        if device.node_id == self.me() {
            return Ok(self.group_list(&device.name, |a| agent.is_none_or(|ag| ag.cert.cert.grants.iter().any(|g| g.allows(a)))));
        }
        let now = self.system.now().0;
        if agent.is_none() {
            if let Some((at, groups)) = self.port_groups.seen.borrow().get(&device.node_id) {
                if now.saturating_sub(*at) < fresh_ms {
                    return Ok(groups.clone());
                }
            }
        }
        match self.call_node(device, Request::SvcGroups, agent).await {
            Ok(Response::SvcGroups(groups)) => {
                if agent.is_none() {
                    self.port_groups.seen.borrow_mut().insert(device.node_id, (now, groups.clone()));
                }
                Ok(groups)
            }
            Ok(other) => Err(internal(format!("对方的回应无法理解：{other:?}"))),
            Err(e) if e.code == ErrorCode::UnsupportedVersion => Err(err(ErrorCode::UnsupportedVersion, old_peer(&device.name))),
            Err(e) => Err(e),
        }
    }

    /// 使用方：端口属于哪个组。先看缓存，不在时（缓存不算太新）再问一次。
    async fn pick_group(&self, device: &Device, proto: PortProto, port: u16) -> Result<(Option<String>, Vec<ServiceGroupInfo>), WireError> {
        let groups = self.device_groups(device, None, GROUP_CACHE_MS).await?;
        if let Some(name) = group_for(&groups, proto, port) {
            return Ok((Some(name.to_owned()), groups));
        }
        let groups = self.device_groups(device, None, GROUP_REFRESH_MIN_MS).await?;
        Ok((group_for(&groups, proto, port).map(str::to_owned), groups))
    }

    async fn pick_or_block(&self, device: &str, proto: PortProto, port: u16, trace: &mut FlowTrace) -> Result<(Device, String), ProxyFail> {
        let device = self.resolve(device).map_err(|e| ProxyFail::Unreachable(e.message))?;
        let (group, groups) = self.pick_group(&device, proto, port).await.map_err(|e| {
            trace.detail(&e.message);
            ProxyFail::Unreachable(e.message)
        })?;
        match group {
            Some(g) => {
                trace.detail(&format!("{}.internal 的 {port}/{proto} 属于端口组 {g}", device.name));
                Ok((device, g))
            }
            None => {
                trace.blocked("device_port_not_published");
                let why = format!("{} 没有把 {port}/{proto} 发布在对本机开放的端口组里（{}）", device.name, describe(&groups));
                trace.detail(&why);
                Err(ProxyFail::Denied(why))
            }
        }
    }

    /// 到发布方打开一条端口组的流，名册旧时推一次再试。
    async fn open_group_stream(&self, device: &Device, body: Request, trace: &mut FlowTrace) -> Result<<T::Conn as Connection>::Stream, ProxyFail> {
        for attempt in 0..2 {
            match self.open_stream_with_path(device, body.clone(), None, true).await {
                Ok((stream, path)) => {
                    trace.overlay(self.system.now().0, path);
                    return Ok(stream);
                }
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    let _ = self.push_roster(device.node_id).await;
                }
                Err(OpenError::StaleRoster) => break,
                Err(OpenError::Remote(e)) => {
                    return Err(match e.code {
                        ErrorCode::Denied | ErrorCode::ApprovalDenied | ErrorCode::ApprovalTimeout => {
                            trace.blocked("authorization_denied");
                            ProxyFail::Denied(e.message)
                        }
                        ErrorCode::NotFound | ErrorCode::InvalidInput => {
                            // 缓存过期（对方刚撤销或改了组）：下次重新问。
                            self.port_groups.seen.borrow_mut().remove(&device.node_id);
                            trace.blocked("device_port_not_published");
                            ProxyFail::Denied(e.message)
                        }
                        ErrorCode::UnsupportedVersion => ProxyFail::Unreachable(old_peer(&device.name)),
                        _ => ProxyFail::Unreachable(e.message),
                    });
                }
                Err(OpenError::Io(e)) => return Err(ProxyFail::Unreachable(format!("连不上 {}：{e}", device.name))),
            }
        }
        Err(ProxyFail::Unreachable("对方的名册始终比本机旧".into()))
    }

    /// `<设备>.internal:<端口>` 的 TCP。
    pub(crate) async fn open_device_tcp(&self, device: &str, port: u16, trace: &mut FlowTrace) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let (device, group) = self.pick_or_block(device, PortProto::Tcp, port, trace).await?;
        if device.node_id == self.me() {
            let addr = self.group_target(&device.name, &group, PortProto::Tcp, port).map_err(|e| ProxyFail::Denied(e.message))?;
            let stream = self.system.tcp_connect(addr).await.map_err(|e| ProxyFail::Unreachable(format!("端口组 {group} 的本机程序没有在 {port} 上运行（{e}）")))?;
            trace.direct(self.system.now().0);
            return Ok(Upstream::Tcp(stream));
        }
        let body = Request::SvcGroupConnect { name: group, port };
        self.open_group_stream(&device, body, trace).await.map(Upstream::Remote)
    }

    /// `<设备>.internal:<端口>` 的 UDP。
    pub(crate) async fn open_device_udp(&self, device: &str, port: u16, trace: &mut FlowTrace) -> Result<UdpOutbound<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let (device, group) = self.pick_or_block(device, PortProto::Udp, port, trace).await?;
        if device.node_id == self.me() {
            let addr = self.group_target(&device.name, &group, PortProto::Udp, port).map_err(|e| ProxyFail::Denied(e.message))?;
            let udp = self.system.udp_connect(addr).await.map_err(|e| ProxyFail::Unreachable(format!("端口组 {group} 的 UDP 套接字打不开：{e}")))?;
            trace.direct(self.system.now().0);
            return Ok(UdpOutbound::Direct(udp));
        }
        let body = Request::SvcGroupDatagram { name: group, port };
        self.open_group_stream(&device, body, trace).await.map(UdpOutbound::Nexus)
    }

    /// `nexus ls <设备>` 的端口组部分（本机控制通道）。
    pub(crate) async fn remote_groups(&self, node: &str, agent: Option<&AgentCredential>) -> Result<(String, Vec<ServiceGroupInfo>), WireError> {
        let device = self.resolve_for(node, agent)?;
        if device.node_id == self.me() {
            self.authorize_local_wait(agent, &Request::SvcGroups).await?;
        }
        let groups = self.device_groups(&device, agent, 0).await?;
        Ok((device.name, groups))
    }

    /// `nexus route explain <设备>.internal:<端口>`：问一次对方开放的组，说明 TCP / UDP 各属于哪个组。
    pub(crate) async fn explain_device(&self, device: &str, port: u16) -> RouteExplanation {
        let blank = |error: String| RouteExplanation::Device {
            device: device.to_owned(),
            port,
            tcp_group: None,
            udp_group: None,
            groups: Vec::new(),
            error: Some(error),
        };
        let resolved = match self.resolve(device) {
            Ok(d) => d,
            Err(_) => return blank(format!("网络里没有叫 {device} 的设备")),
        };
        match self.device_groups(&resolved, None, 0).await {
            Ok(groups) => RouteExplanation::Device {
                device: resolved.name,
                port,
                tcp_group: group_for(&groups, PortProto::Tcp, port).map(str::to_owned),
                udp_group: group_for(&groups, PortProto::Udp, port).map(str::to_owned),
                groups,
                error: None,
            },
            Err(e) => blank(e.message),
        }
    }
}

/// 发布方对端口组请求的处理结果。
pub(crate) enum GroupDispatch {
    Pipe { addr: SocketAddr, name: String },
    Datagram { addr: SocketAddr, name: String },
}

/// 给人看的说明（命令行与诊断共用）。
pub fn explain_text(target: &str, e: &RouteExplanation) -> Option<String> {
    let RouteExplanation::Device { device, port, tcp_group, udp_group, groups, error } = e else { return None };
    if let Some(error) = error {
        return Some(format!("{target} → 无法判断 {device} 的这个端口是否开放（连接会失败）：{error}"));
    }
    let open = describe(groups);
    Some(match (tcp_group, udp_group) {
        (None, None) => format!("{target} → 拒绝：{device} 没有把 {port} 发布在对本机开放的端口组里（{open}）"),
        (tcp, udp) => {
            let part = |p: &str, g: &Option<String>| match g {
                Some(g) => format!("{p} 属于端口组 {g}（放行，授权 svc.connect@{device}/svc/{g}）"),
                None => format!("{p} 不在端口组里（拒绝）"),
            };
            format!("{target} → 经 Nexus 到 {device} 的设备地址：{}；{}", part("TCP", tcp), part("UDP", udp))
        }
    })
}
