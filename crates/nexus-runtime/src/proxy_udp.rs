//! Forward datagrams captured by the TUN to a private service or a selected exit.

use super::{
    datagrams, drain, err, FlowTrace, Node, OpenError, ProxyFail, ProxyStream, TunRouting,
    PROXY_HANDSHAKE_TIMEOUT,
};
use nexus_fabric::{write_response, Connection, Transport};
use nexus_net_core::route::{self, Decision, Outbound};
use nexus_net_core::{socks5, Host, Target};
use nexus_sys::{System, UdpConn};
use nexus_wire::flow::{FlowOutcome, FlowProtocol};
use nexus_wire::{ErrorCode, Request, Response, WireError};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 出口 UDP 去重窗口：同一条出口流内，窗口里逐字节相同的载荷只发一遍。
///
/// 为什么需要它（证据与诚实口径）：2026-12-26 anchor pcap 实测，出口流量
/// 1674 个唯一载荷中 1360 个恰好出现 2 遍；双份载荷源端口相同（如
/// 192.3.53.155:34342 两份）、时间戳相同、IP ID 连续——即双份经同一个出口
/// socket 发出，是同一条 ExitDatagram 流内的两帧，不是 NAT 或网络复制；
/// 入站方向双份同样同源端口。重复帧确实在同一条出口流内到达，这一点已被
/// pcap 证明；但帧层泄漏的精确来源未定案：Nexus 内部两处故意冗余（转接
/// UDP 数据面对 ≤300B 的 QUIC 包双发、交互优先级流帧在另一条路径再发一份）
/// 按代码都应在接收端 QUIC 层按包号/流偏移去重，不应漏到应用层。本 PR 不
/// 宣称根因已修，只在出口边界兜底去重：边界外是外部服务器，它只看到原始
/// UDP，同一载荷背靠背到达两次会让对端 QUIC/TURN 握手 stall。根因定位是
/// 后续项（见 PR #368 讨论）。
///
/// 窗口取 100ms：覆盖 pcap 观测到的背靠背副本（同时间戳到达）；副本若走
/// 路径差超过窗口的路径到达，仍会漏过去——窗口是兜底，不是保证。合法的
/// 同载荷重发间隔通常远大于此——STUN 初始 RTO 500ms 起（RFC 5389），DNS
/// 重试 ≥1s 量级，QUIC/WireGuard 重传的载荷不逐字节相同（包号/加密不同）
/// 或间隔数秒。
///
/// 取舍（明说）：这是按载荷内容去重，分不清「内部冗余副本」和「应用故意
/// 同载荷」。fire-and-forget 的同载荷流量（statsd、syslog、遥测上报等）在
/// 100ms 内发两遍逐字节相同的数据会被合并成一遍，且没有重传兜底；应用
/// 故意双发做抗丢包冗余时，那份冗余在出口边界被移除。换来的是外部服务
/// 器不再收到系统性双份。范围也只限出口方向：回程（外部服务器→应用）与
/// 本地 UDP 服务（`serve_datagram`）有意不做，是后续项。
const EGRESS_DEDUP_WINDOW: Duration = Duration::from_millis(100);
/// 每条出口流保留的去重条目上限。超限先清过期条目，仍超限则逐出最旧的
/// 条目（fail-open：被逐出载荷的副本可能再发一遍，宁可放行一份重复，
/// 也不让状态无界增长；逐出最旧而非整体清空，避免悬崖式全部失效）。
const EGRESS_DEDUP_CAP: usize = 1024;
/// diag 抑制计数汇总的节流间隔：抑制量大时（pcap 量级为每秒数十份）逐份
/// 记 diag 会淹没诊断日志，故只在首次抑制、每满这么多份、以及流结束时
/// 各记一条带累计数的 `exit.udp_dedup` 事件。
const EGRESS_DEDUP_DIAG_EVERY: u64 = 1000;

/// 一条出口 UDP 流的去重状态：载荷指纹 → 首次发送时刻，另带抑制计数。
/// 指纹是两个独立的 64 位哈希加长度；碰撞的后果至多是丢一个 UDP 数据报。
/// 重复到达不刷新时刻，避免周期性同载荷被无限抑制。
#[derive(Default)]
struct EgressDedup {
    seen: HashMap<(u64, u64, usize), Instant>,
    suppressed: u64,
}

fn payload_fingerprint(data: &[u8]) -> (u64, u64, usize) {
    // FNV-1a 与一个不同种子的多项式哈希，足够区分非对抗载荷。
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0x8422_2325_cbf2_9ce4;
    for &byte in data {
        a = (a ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        b = (b.wrapping_mul(0x0000_0100_0000_01b3)) ^ u64::from(byte).rotate_left(23);
    }
    (a, b, data.len())
}

impl EgressDedup {
    /// 这个载荷现在该不该发往外部服务器。窗口内见过逐字节相同的载荷则不发，
    /// 并累加抑制计数（供 diag 汇总，见 [`EGRESS_DEDUP_DIAG_EVERY`]）。
    fn should_send(&mut self, data: &[u8], now: Instant) -> bool {
        let key = payload_fingerprint(data);
        if let Some(first) = self.seen.get(&key) {
            if now.duration_since(*first) < EGRESS_DEDUP_WINDOW {
                self.suppressed += 1;
                return false;
            }
        }
        self.seen.insert(key, now);
        if self.seen.len() > EGRESS_DEDUP_CAP {
            // 先回收过期条目；过期条目平时留在表里也无害（查表时按窗口判
            // 过期），只在超限时回收，状态始终有界。
            self.seen
                .retain(|_, first| now.duration_since(*first) < EGRESS_DEDUP_WINDOW);
            // 仍超限：逐出最旧的条目直到回到上限（fail-open 只影响被逐出
            // 的那一份，不整体清空）。刚插入的条目不参与逐出，保证「刚发
            // 过的载荷在窗口内必被去重」不被同刻的逐出打破。
            while self.seen.len() > EGRESS_DEDUP_CAP {
                let Some(oldest) = self
                    .seen
                    .iter()
                    .filter(|(k, _)| **k != key)
                    .min_by_key(|(_, first)| **first)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// 本流至今抑制了多少份窗口内重复载荷。
    fn suppressed(&self) -> u64 {
        self.suppressed
    }
}

pub(crate) enum UdpOutbound<Tcp, Remote> {
    Direct(UdpConn),
    Nexus(Remote),
    Socks5 {
        control: Tcp,
        relay: UdpConn,
        header: Vec<u8>,
    },
}

impl<T: Transport, S: System> Node<T, S> {
    pub(super) async fn serve_tun_udp(
        &self,
        client: ProxyStream,
        dst: SocketAddr,
        routing: TunRouting,
    ) {
        let Some(target) = self.tun_target(dst, &routing) else {
            self.record_blocked_tun(dst, FlowProtocol::Udp, "unavailable_tun_target");
            return;
        };
        let direct_allowed = matches!(routing, TunRouting::Application { .. } | TunRouting::FullCapture)
            || matches!(target.host, Host::Ip(_));
        let layered = self.managed_route_layer(&target, &routing);
        let mut trace = self.flow_trace_layered("tun", FlowProtocol::Udp, &target, routing.application_id(), &layered);
        let decision = layered.decision;
        match self.open_udp_outbound(&target, decision.clone(), direct_allowed, &mut trace).await {
            Ok(outbound) => {
                let actual_exit = trace.policy_exit_identity();
                let flow_id = self.finish_flow(trace, Some(FlowOutcome::Forwarding));
                let Some(mut policy) = self.guard_policy_flow(flow_id, &target, routing, actual_exit, decision) else {
                    self.update_flow(flow_id, FlowOutcome::Blocked, Some("policy_changed"));
                    return;
                };
                let on_reply = || self.update_flow(flow_id, FlowOutcome::ReplyObserved, None);
                tokio::select! {
                    biased;
                    _ = &mut policy.revoked => self.update_flow(flow_id, FlowOutcome::Blocked, Some("policy_changed")),
                    result = outbound.forward(client, &target, on_reply) => if let Err(e) = result {
                        self.update_flow(flow_id, FlowOutcome::Failed, Some("transfer_failed"));
                        eprintln!("nexus daemon: UDP {target}：{e}");
                    },
                }
            }
            Err(e) => {
                trace.failure(&e);
                self.finish_flow(trace, None);
                eprintln!("nexus daemon: UDP {target}：{e}");
            }
        }
    }

    pub(crate) async fn open_udp_outbound(
        &self,
        target: &Target,
        decision: Decision,
        direct_allowed: bool,
        trace: &mut FlowTrace,
    ) -> Result<UdpOutbound<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        self.enforce_dns_policy_on_dial(target, trace)?;
        let outbound = match decision {
            Decision::Service { device, service } => {
                return self.open_udp_service(&device, service, trace).await
            }
            Decision::Device { device } => return self.open_device_udp(&device, target.port, trace).await,
            Decision::Rule { outbound, .. } | Decision::Default(outbound) => outbound,
            Decision::BadInternalName => {
                trace.blocked("invalid_internal_target");
                return Err(ProxyFail::Rejected);
            }
        };
        // R108：UDP 不参与自适应，走这个目标当前选中的路径，没有选过时直连。
        let outbound = match outbound {
            Outbound::Adaptive(_) => match self.adaptive_udp_path(target).strip_prefix("via:") {
                Some(device) => Outbound::Exit(device.to_string()),
                None => Outbound::Direct,
            },
            other => other,
        };
        match outbound {
            Outbound::Exit(device) => {
                let body = Request::ExitDatagram {
                    target: target.to_string(),
                };
                trace.select_exit(self.resolve(&device).ok().as_ref());
                let (stream, path) = self.open_exit_stream(&device, body).await?;
                trace.overlay(self.system.now().0, path);
                Ok(UdpOutbound::Nexus(stream))
            }
            // R107：和 TCP 同一段决策：先定出口身份，满足不了就阻断。
            Outbound::Policy(name) => {
                self.via_exit_policy(&name, trace, |device| async move {
                    let body = Request::ExitDatagram { target: target.to_string() };
                    self.open_exit_stream(&device, body).await.map(|(stream, path)| (UdpOutbound::Nexus(stream), path))
                })
                .await
            }
            Outbound::Socks5(upstream) => {
                trace.note_upstream_boundary();
                tokio::time::timeout(
                    PROXY_HANDSHAKE_TIMEOUT,
                    self.open_udp_socks(&upstream, target),
                )
                .await
                .map_err(|_| ProxyFail::Unreachable(format!("上游代理 {upstream} 的 UDP 握手超时")))?
                .map_err(|e| ProxyFail::Unreachable(format!("上游代理 {upstream} 的 UDP 转发失败：{e}")))
            }
            Outbound::Direct if direct_allowed => {
                let ips = match &target.host {
                    Host::Ip(ip) => vec![*ip],
                    Host::Name(name) => self
                        .system
                        .resolve(name)
                        .await
                        .map_err(|e| ProxyFail::Dns(format!("解析不了 {name}：{e}")))?,
                };
                let mut last = format!("{target} 没有地址");
                for ip in ips {
                    match self
                        .system
                        .udp_connect(SocketAddr::new(ip, target.port))
                        .await
                    {
                        Ok(udp) => {
                            trace.direct(self.system.now().0);
                            return Ok(UdpOutbound::Direct(udp));
                        }
                        Err(e) => last = format!("打不开放往 {target} 的 UDP 套接字：{e}"),
                    }
                }
                Err(ProxyFail::Refused(last))
            }
            // A cached Fake IP outlives a rule change. Legacy capture does not
            // send that packet directly if its proxy rule was removed.
            Outbound::Direct => {
                trace.blocked("fake_ip_direct_forbidden");
                Err(ProxyFail::Rejected)
            }
            Outbound::Reject | Outbound::Adaptive(_) => Err(ProxyFail::Rejected),
        }
    }

    async fn open_udp_service(
        &self,
        device: &str,
        name: String,
        trace: &mut FlowTrace,
    ) -> Result<UdpOutbound<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let device = self
            .resolve(device)
            .map_err(|e| ProxyFail::Unreachable(e.message))?;
        if device.node_id == self.me() {
            let addr = self
                .services
                .borrow()
                .iter()
                .find(|s| s.name == name && s.proto == "udp")
                .map(|s| s.addr)
                .ok_or_else(|| ProxyFail::Unreachable(format!("本机没有发布 UDP 服务 {name}")))?;
            let udp = self.system.udp_connect(addr).await.map_err(|e| {
                ProxyFail::Unreachable(format!("服务 {name} 的 UDP 套接字打不开：{e}"))
            })?;
            trace.direct(self.system.now().0);
            return Ok(UdpOutbound::Direct(udp));
        }
        let body = Request::SvcDatagram { name };
        for attempt in 0..2 {
            match self.open_stream_with_path(&device, body.clone(), None, true).await {
                Ok((stream, path)) => {
                    trace.overlay(self.system.now().0, path);
                    return Ok(UdpOutbound::Nexus(stream));
                }
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    let _ = self.push_roster(device.node_id).await;
                }
                Err(OpenError::StaleRoster) => break,
                Err(OpenError::Remote(e)) => {
                    if e.code == ErrorCode::Denied {
                        trace.blocked("authorization_denied");
                    }
                    return Err(ProxyFail::Unreachable(e.message));
                }
                Err(OpenError::Io(e)) => {
                    return Err(ProxyFail::Unreachable(format!(
                        "连不上 {}：{e}",
                        device.name
                    )))
                }
            }
        }
        Err(ProxyFail::Unreachable("对方的名册始终比本机旧".into()))
    }

    async fn open_udp_socks(
        &self,
        upstream: &str,
        target: &Target,
    ) -> io::Result<UdpOutbound<S::Tcp, <T::Conn as Connection>::Stream>> {
        let header = socks5::udp_header(target).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "SOCKS5 目标名长度不合法")
        })?;
        let (mut control, peer_ip) = self
            .connect_socks_upstream(upstream)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let bound = socks_associate(&mut control).await?;
        if bound.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 返回了无效的 UDP 中继端口",
            ));
        }
        let ips = match &bound.host {
            Host::Ip(ip) if ip.is_unspecified() => vec![peer_ip],
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => {
                if is_internal(&bound) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SOCKS5 返回了 Nexus 私有中继域名",
                    ));
                }
                self.system.resolve(name).await?
            }
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "SOCKS5 UDP 中继没有地址");
        for ip in ips {
            match self
                .system
                .udp_connect(SocketAddr::new(ip, bound.port))
                .await
            {
                Ok(relay) => {
                    return Ok(UdpOutbound::Socks5 {
                        control,
                        relay,
                        header,
                    })
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    pub(super) async fn serve_exit_datagram<St: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: St,
        target: Target,
    ) {
        let udp = match self.connect_exit_udp(&target).await {
            Ok(udp) => udp,
            Err(e) => {
                if write_response(&mut stream, &Response::Error(e))
                    .await
                    .is_ok()
                {
                    let _ = stream.shutdown().await;
                    drain(&mut stream).await;
                }
                return;
            }
        };
        if write_response(&mut stream, &Response::Ok).await.is_ok() {
            // 出口边界去重（R102）：同一条流窗口内逐字节相同的载荷只发一遍，
            // 内部冗余的第二份副本不发往外部服务器（证据与取舍见
            // EGRESS_DEDUP_WINDOW 的注释）。回程方向有意不去重。
            let dedup = RefCell::new(EgressDedup::default());
            let result = datagrams::relay(
                stream,
                async |b: &[u8]| {
                    let suppressed = {
                        let mut dedup = dedup.borrow_mut();
                        if dedup.should_send(b, Instant::now()) {
                            None
                        } else {
                            Some(dedup.suppressed())
                        }
                    };
                    match suppressed {
                        None => udp.send(b).await,
                        Some(count) => {
                            // 抑制计数进 diag（节流汇总，见 EGRESS_DEDUP_DIAG_EVERY）：
                            // 真机上能从诊断日志看出兜底到底拦了多少、是否还在发生。
                            if count == 1 || count % EGRESS_DEDUP_DIAG_EVERY == 0 {
                                nexus_fabric::diag::emit(
                                    "exit.udp_dedup",
                                    nexus_fabric::diag::json!({
                                        "target": target.to_string(),
                                        "suppressed": count,
                                    }),
                                );
                            }
                            Ok(b.len())
                        }
                    }
                },
                async |b: &mut [u8]| udp.recv(b).await.map(Some),
            )
            .await;
            let suppressed = dedup.borrow().suppressed();
            if suppressed > 0 {
                nexus_fabric::diag::emit(
                    "exit.udp_dedup",
                    nexus_fabric::diag::json!({
                        "target": target.to_string(),
                        "suppressed": suppressed,
                        "final": true,
                    }),
                );
            }
            if let Err(e) = result {
                eprintln!("nexus daemon: 出口 UDP {target}：{e}");
            }
        }
    }

    async fn connect_exit_udp(&self, target: &Target) -> Result<UdpConn, WireError> {
        if target.port == 0 || is_internal(target) {
            return Err(err(
                ErrorCode::InvalidInput,
                format!("无效的公网 UDP 目标：{target}"),
            ));
        }
        let mut last = String::new();
        for addr in self.exit_addresses(target).await? {
            match self.system.udp_connect(addr).await {
                Ok(udp) => return Ok(udp),
                Err(e) => last = format!("出口打不开 {target} 的 UDP 套接字：{e}"),
            }
        }
        Err(err(ErrorCode::Unreachable, last))
    }
}

fn is_internal(target: &Target) -> bool {
    matches!(
        route::decide(target, &[]),
        Decision::Service { .. } | Decision::Device { .. } | Decision::BadInternalName
    )
}

/// The proxy advertises UDP support by successfully replying to UDP ASSOCIATE.
async fn socks_associate(
    control: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<Target> {
    control.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await?;
    if greeting != socks5::NO_AUTH {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "上游不接受无认证 SOCKS5",
        ));
    }
    control.write_all(&socks5::UDP_ASSOCIATE).await?;
    let mut reply = vec![0; 5];
    control.read_exact(&mut reply).await?;
    if reply[0] != 5 || reply[2] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "无法识别 UDP ASSOCIATE 回应",
        ));
    }
    if reply[1] != 0 {
        let kind = match reply[1] {
            2 => io::ErrorKind::PermissionDenied,
            7 => io::ErrorKind::Unsupported,
            _ => io::ErrorKind::ConnectionRefused,
        };
        return Err(io::Error::new(
            kind,
            format!("上游拒绝 UDP ASSOCIATE（回应码 {}）", reply[1]),
        ));
    }
    let size = match reply[3] {
        1 => 10,
        4 => 22,
        3 => 7 + usize::from(reply[4]),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "无法识别 UDP 中继地址类型",
            ))
        }
    };
    reply.resize(size, 0);
    control.read_exact(&mut reply[5..]).await?;
    socks5::bound_address(&reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "无法识别 UDP 中继地址"))
}

impl<Tcp: AsyncRead + Unpin, Remote: AsyncRead + AsyncWrite + Unpin> UdpOutbound<Tcp, Remote> {
    async fn forward(self, client: ProxyStream, target: &Target, on_reply: impl FnOnce()) -> io::Result<()> {
        // Each read from the TUN yields one packet. Preserve this boundary on every hop.
        let (mut rd, mut wr) = tokio::io::split(client);
        let mut first_reply = Some(on_reply);
        let send = async |b: &[u8]| {
            wr.write_all(b).await?;
            if let Some(reply_observed) = first_reply.take() {
                reply_observed();
            }
            Ok(b.len())
        };
        let recv = async |b: &mut [u8]| read_tun_datagram(&mut rd, b).await;
        match self {
            Self::Direct(udp) => {
                datagrams::bridge(
                    recv,
                    send,
                    async |b: &[u8]| udp.send(b).await,
                    async |b: &mut [u8]| udp.recv(b).await,
                )
                .await
            }
            Self::Nexus(stream) => {
                datagrams::relay(stream, send, async |buf: &mut [u8]| {
                    read_tun_datagram(&mut rd, buf)
                        .await
                        .map(|n| (n != 0).then_some(n))
                })
                .await
            }
            Self::Socks5 {
                mut control,
                relay,
                header,
            } => {
                let mut buf = vec![0; 65535];
                let send_to_relay = async |data: &[u8]| {
                    let mut packet = Vec::with_capacity(header.len() + data.len());
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(data);
                    relay.send(&packet).await
                };
                let recv_from_relay = async |out: &mut [u8]| loop {
                    let size = relay.recv(&mut buf).await?;
                    if let Some((origin, data)) = socks5::parse_udp_packet(&buf[..size]) {
                        if reply_matches(target, &origin) && data.len() <= out.len() {
                            out[..data.len()].copy_from_slice(data);
                            return Ok(data.len());
                        }
                    }
                };
                let mut control_byte = [0; 1];
                tokio::select! {
                    result = datagrams::bridge(recv, send, send_to_relay, recv_from_relay) => result,
                    result = control.read(&mut control_byte) => {
                        result?;
                        Err(io::Error::new(io::ErrorKind::ConnectionAborted, "SOCKS5 UDP 控制连接已关闭或发送了意外数据"))
                    }
                }
            }
        }
    }
}

fn reply_matches(target: &Target, origin: &Target) -> bool {
    target.port == origin.port
        && match (&target.host, &origin.host) {
            (Host::Name(name), Host::Name(origin)) => name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(origin.trim_end_matches('.')),
            (Host::Name(_), Host::Ip(ip)) => !ip.is_unspecified(),
            (Host::Ip(ip), Host::Ip(origin)) => ip == origin,
            (Host::Ip(_), Host::Name(_)) => false,
        }
}

/// The TUN stack signals normal UDP inactivity with a read timeout.
async fn read_tun_datagram(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
) -> io::Result<usize> {
    match reader.read(buf).await {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(0),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    struct ReadError(io::ErrorKind);

    impl AsyncRead for ReadError {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(self.0.into()))
        }
    }

    // covers: R102
    #[test]
    fn egress_dedup_sends_duplicate_payload_once() {
        let mut dedup = EgressDedup::default();
        let t0 = Instant::now();
        let payload = [7u8; 200];
        assert!(dedup.should_send(&payload, t0));
        // 双发副本背靠背到达：第二份不发。
        assert!(!dedup.should_send(&payload, t0 + Duration::from_millis(1)));
        assert!(!dedup.should_send(&payload, t0 + EGRESS_DEDUP_WINDOW / 2));
        // 不同载荷不受影响，哪怕只差一个字节或长度不同。
        let mut other = payload;
        other[0] = 8;
        assert!(dedup.should_send(&other, t0 + Duration::from_millis(1)));
        assert!(dedup.should_send(&payload[..199], t0 + Duration::from_millis(1)));
        assert!(dedup.should_send(&[], t0));
        assert!(!dedup.should_send(&[], t0 + Duration::from_millis(1)));
        // 抑制计数供 diag 汇总：上面恰好抑制了 3 份（payload 两次、空载荷一次）。
        assert_eq!(dedup.suppressed(), 3);
    }

    // covers: R102
    #[test]
    fn egress_dedup_allows_legit_retransmit_after_window() {
        let mut dedup = EgressDedup::default();
        let t0 = Instant::now();
        let payload = b"stun binding request";
        assert!(dedup.should_send(payload, t0));
        // 合法重传间隔远大于窗口（STUN RTO 500ms 起）：不误杀。
        assert!(dedup.should_send(payload, t0 + Duration::from_millis(500)));
        // 窗口过期后同载荷可再发，且以这次发送重新计时。
        let t1 = t0 + Duration::from_millis(500);
        assert!(!dedup.should_send(payload, t1 + Duration::from_millis(10)));
        assert!(dedup.should_send(payload, t1 + EGRESS_DEDUP_WINDOW));
    }

    // covers: R102
    #[test]
    fn egress_dedup_duplicate_does_not_extend_window() {
        let mut dedup = EgressDedup::default();
        let t0 = Instant::now();
        let payload = b"periodic identical payload";
        assert!(dedup.should_send(payload, t0));
        // 周期性同载荷在窗口内被抑制，但不刷新计时：窗口一过就能再发，
        // 不会被无限抑制。
        assert!(!dedup.should_send(payload, t0 + Duration::from_millis(90)));
        assert!(dedup.should_send(payload, t0 + Duration::from_millis(110)));
    }

    // covers: R102
    #[test]
    fn egress_dedup_state_is_bounded() {
        let mut dedup = EgressDedup::default();
        let t0 = Instant::now();
        // 同一时刻灌入 3 倍上限的不同载荷：长度精确停在上限，不多不少。
        for i in 0..(EGRESS_DEDUP_CAP as u32 * 3) {
            assert!(dedup.should_send(&i.to_be_bytes(), t0));
            assert_eq!(
                dedup.seen.len(),
                (i as usize + 1).min(EGRESS_DEDUP_CAP),
                "第 {i} 个载荷后状态长度"
            );
        }
        // 窗口过后新载荷触发过期回收：旧条目全部过期，只剩刚插入的这一条，
        // 状态不随流时长增长。
        let later = t0 + EGRESS_DEDUP_WINDOW * 2;
        assert!(dedup.should_send(b"fresh", later));
        assert_eq!(dedup.seen.len(), 1);
        // 回收后再灌满，长度仍精确停在上限。
        for i in 0..(EGRESS_DEDUP_CAP as u32) {
            assert!(dedup.should_send(&i.to_be_bytes(), later));
        }
        assert_eq!(dedup.seen.len(), EGRESS_DEDUP_CAP);
    }

    // covers: R102
    #[test]
    fn egress_dedup_cap_evicts_oldest_fail_open() {
        let mut dedup = EgressDedup::default();
        let t0 = Instant::now();
        // 填满上限：第 0 个最旧，时刻严格递增（都在窗口内），逐出对象唯一。
        for i in 0..(EGRESS_DEDUP_CAP as u32) {
            assert!(dedup.should_send(&i.to_be_bytes(), t0 + Duration::from_micros(u64::from(i) * 90)));
        }
        assert_eq!(dedup.seen.len(), EGRESS_DEDUP_CAP);
        // 再来一个新载荷：逐出最旧的第 0 个，而不是整体清空。
        let now = t0 + Duration::from_millis(95);
        assert!(dedup.should_send(b"one-too-many", now));
        assert_eq!(dedup.seen.len(), EGRESS_DEDUP_CAP);
        // fail-open：被逐出的第 0 个载荷在窗口内再来会被放行（宁可多发一份）。
        assert!(dedup.should_send(&0u32.to_be_bytes(), now));
        // 其余条目不受悬崖影响：较新的载荷窗口内重复仍被抑制。
        let recent = (EGRESS_DEDUP_CAP as u32 - 1).to_be_bytes();
        assert!(!dedup.should_send(&recent, now));
        assert!(!dedup.should_send(b"one-too-many", now));
    }

    #[tokio::test]
    async fn tun_udp_idle_timeout_ends_the_flow_without_an_error() {
        let mut buf = [0; 8];
        let mut idle = ReadError(io::ErrorKind::TimedOut);
        let mut broken = ReadError(io::ErrorKind::BrokenPipe);
        assert_eq!(read_tun_datagram(&mut idle, &mut buf).await.unwrap(), 0);
        assert_eq!(
            read_tun_datagram(&mut broken, &mut buf)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe,
        );
    }
}
