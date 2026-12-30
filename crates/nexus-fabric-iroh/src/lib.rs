//! 驱动：基于 iroh 的真实传输。
//!
//! 节点标识就是 iroh 的端点标识（Ed25519 公钥），连接握手保证对端确实持有对应的私钥。
//! 地址提示是 iroh 端点地址（直连地址和中继地址）的编码；在打开了地址发现的情况下，
//! 没有提示也能按标识拨号。
#![forbid(unsafe_code)]

use iroh::endpoint::{presets, Connection as IrohConnection, QuicTransportConfig, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, Watcher};
use nexus_core_proto::{NodeId, PathKind};
use nexus_fabric::{Connection, Proto, Transport};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use tokio::io::Join;

/// 后台握手的结果：成功的连接，或失败时对方的来路与错误。
#[cfg(not(target_arch = "wasm32"))]
type HandshakeDone = Result<IrohConnection, (conn_diag::IncomingFrom, String)>;
#[cfg(target_arch = "wasm32")]
type HandshakeDone = Result<IrohConnection, ()>;

/// 交给 `accept` 的连接：本机连出去的，或后台握手结束的连进来的。
enum Ready {
    Own(IrohConnection),
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Handshake(HandshakeDone),
}

#[cfg(not(target_arch = "wasm32"))]
mod conn_diag;
#[cfg(not(target_arch = "wasm32"))]
mod metered;
#[cfg(not(target_arch = "wasm32"))]
pub use metered::set_system_networks;
#[cfg(not(target_arch = "wasm32"))]
pub mod egress_guard;
#[cfg(not(target_arch = "wasm32"))]
pub mod egress_proxy;
#[cfg(not(target_arch = "wasm32"))]
pub use egress_proxy::EgressProxy;
#[cfg(not(target_arch = "wasm32"))]
pub mod discovery;
#[cfg(not(target_arch = "wasm32"))]
pub mod rendezvous;
#[cfg(not(target_arch = "wasm32"))]
mod peer_lookup;
#[cfg(not(target_arch = "wasm32"))]
pub mod pool;
#[cfg(not(target_arch = "wasm32"))]
pub mod transit;
#[cfg(not(target_arch = "wasm32"))]
pub mod transit_udp;

/// 每条路径的心跳间隔（直连/桌面默认）。
const PATH_KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(1);
/// 一条路径这么久没有回应就放弃它（直连/桌面默认）。
const PATH_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// `--relay-only` 高延迟中继/沙箱场景默认路径心跳与空闲超时，避免 500ms-2.5s RTT 抖动误踢可用路径。
const RELAY_ONLY_PATH_KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(3);
const RELAY_ONLY_PATH_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn default_path_timeouts(direct: bool) -> (std::time::Duration, std::time::Duration) {
    if direct {
        (PATH_KEEP_ALIVE, PATH_IDLE_TIMEOUT)
    } else {
        (RELAY_ONLY_PATH_KEEP_ALIVE, RELAY_ONLY_PATH_IDLE_TIMEOUT)
    }
}

/// 桌面默认与移动端电源模式（R281）的路径保活参数。
/// 桌面默认由 `Config::keepalive = None` 保持现有 1s/5s 行为；移动端由常驻程序按
/// `PowerPolicy` 注入（见 `nexus-net-core::power` 的 NAT/中继论证）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathKeepAlive {
    pub path_keep_alive: std::time::Duration,
    pub path_idle_timeout: std::time::Duration,
    pub connection_keep_alive: std::time::Duration,
    pub connection_idle_timeout: std::time::Duration,
}
/// 发起 Rpc/数据连接时的总超时：网络黑洞、NAT 限制、对端 crash 未清理等场景下，
/// dial 的 QUIC 握手没有上限时间保护，这里给一个兜底。
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// 转接连接的超时更短（转接本应是快速的 fallback）。
const TRANSIT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 中继的选择。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relay {
    /// iroh 的公共中继。
    Default,
    /// 不使用中继：只有能直连的节点之间才能通信。
    Disabled,
    /// 自己部署的中继。
    Custom(String),
    /// 多个候选中继（R127）：启动时指定的，优先级均为 0（R191），iroh 在其中选 home relay，Nexus 在它故障时切换。
    /// 可以混入公共中继的地址（`public_relay_urls`）：公共中继只作后备，
    /// 不进自有中继的优先集（R182），自建中继可用时 home 仍优先选自建的。
    /// 网页节点只用一个中继，不编译（页面体积）。
    #[cfg(not(target_arch = "wasm32"))]
    Pool(Vec<String>),
}

/// iroh 公共中继（`--relay default`）的地址。混用时把它们展开进候选池，
/// 而不是让自建地址把公共中继整体替换掉。
pub fn public_relay_urls() -> Vec<String> {
    use iroh::defaults::prod::*;
    [NA_EAST_RELAY_HOSTNAME, NA_WEST_RELAY_HOSTNAME, EU_RELAY_HOSTNAME, AP_RELAY_HOSTNAME]
        .iter()
        // 经 RelayUrl 规范化，与 default_relay_map 的键是同一种写法。
        .map(|h| format!("https://{h}").parse::<RelayUrl>().map(|u| u.to_string()).unwrap_or_else(|_| format!("https://{h}")))
        .collect()
}

/// 这个地址是不是 iroh 公共中继之一。
pub fn is_public_relay(url: &RelayUrl) -> bool {
    canonical_public_relay(url.as_str()).is_some()
}

/// 手写公共中继地址的等价形式（无尾点、带 `:443`、末尾斜杠）规范化为公共中继的
/// 标准地址；不是公共中继时返回 `None`。分类与去重都走这里，避免同一个公共
/// 中继以两种形态同时进池、一种被当自有一种被当后备。
pub fn canonical_public_relay(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.trim_end_matches('/');
    let host = host.strip_suffix(":443").unwrap_or(host);
    let host = host.trim_end_matches('.');
    public_relay_urls().into_iter().find(|p| {
        p.strip_prefix("https://").map(|h| h.trim_end_matches('/').trim_end_matches('.')) == Some(host)
    })
}

/// 把候选池分成自有中继与公共后备，并给出每个候选的 RelayConfig：
/// 公共中继保留它自己的 QUIC 地址探测配置（和 RelayMode::Default 一样），
/// 自建中继不登记 QUIC 探测（锚点不提供，登记了要等探测超时）。
#[cfg(not(target_arch = "wasm32"))]
fn classify_pool(
    urls: &[String],
    known_public: &[RelayUrl],
) -> io::Result<(Vec<RelayUrl>, Vec<RelayUrl>, Vec<iroh::RelayConfig>)> {
    let public = iroh::defaults::prod::default_relay_map();
    let mut own = Vec::new();
    let mut fallback = Vec::new();
    let mut configs = Vec::new();
    for url in urls {
        let canonical = canonical_public_relay(url).unwrap_or_else(|| url.clone());
        let url: RelayUrl = canonical.parse().map_err(|e| io_err(format!("中继地址无效：{e}")))?;
        if own.contains(&url) || fallback.contains(&url) {
            continue;
        }
        if let Some(config) = public.get(&url) {
            fallback.push(url);
            configs.push((*config).clone());
        } else if known_public.contains(&url) {
            // R291：测试/私有部署注入的公共后备集合也按公共后备档处理。
            fallback.push(url.clone());
            configs.push(iroh::RelayConfig::new(url, None));
        } else {
            own.push(url.clone());
            configs.push(iroh::RelayConfig::new(url, None));
        }
    }
    Ok((own, fallback, configs))
}

/// R288/R291：把候选 URL 规范化为 RelayUrl；公共 URL 统一走 `canonical_public_relay`。
/// 浏览器节点只有一个中继、没有候选池，不编这套池清单解析（守 WASM 体积预算）。
#[cfg(not(target_arch = "wasm32"))]
fn parse_pool_urls(urls: &[String]) -> io::Result<Vec<RelayUrl>> {
    let mut out = Vec::new();
    for raw in urls {
        let canonical = canonical_public_relay(raw).unwrap_or_else(|| raw.clone());
        let url: RelayUrl = canonical.parse().map_err(|e| io_err(format!("中继地址无效：{e}")))?;
        if !out.contains(&url) {
            out.push(url);
        }
    }
    Ok(out)
}

/// R288/R291：给候选 URL 取 RelayConfig；公共中继保留它自己的 QUIC 地址探测配置。
#[cfg(not(target_arch = "wasm32"))]
fn relay_config_for(url: &RelayUrl) -> Arc<iroh::RelayConfig> {
    iroh::defaults::prod::default_relay_map()
        .get(url)
        .map(|c| Arc::new((*c).clone()))
        .unwrap_or_else(|| Arc::new(iroh::RelayConfig::new(url.clone(), None)))
}

#[derive(Clone, Debug)]
pub struct Config {
    pub relay: Relay,
    /// 是否通过 iroh 的公共地址发现服务发布和查找地址。自建碰头地址独立启用。
    pub discovery: bool,
    /// 绑定的本地地址；`None` 时由 iroh 决定。
    pub bind: Option<SocketAddr>,
    /// 是否使用直连（UDP）。`false` 时不开任何 UDP 套接字，只经中继通信，
    /// 和浏览器里的网页节点相同。
    pub direct: bool,
    /// 流量调度（M3.5）：按带宽和时延控制发送量（BBR），不把排队推到网络里；
    /// 同一条连接上按流的优先级发送。关掉只用于对比测量。
    pub scheduling: bool,
    /// 碰头服务（短加入码，M6.1）的地址；`None` 时不用。
    pub rendezvous: Option<String>,
    /// 允许虚拟网卡（TUN/TAP、WireGuard 等）上的地址作直连候选（R189）。
    /// 默认 `false`：隧道地址经转发到达，延迟丢包与中继同级，还会和中继路径反复切换；
    /// 物理网卡上的私网地址不受影响。显式打开才恢复旧行为。
    pub allow_virtual_direct: bool,
    /// 移动端电源模式路径保活（R281）；`None` 保持桌面默认 1s/5s。
    pub keepalive: Option<PathKeepAlive>,
    /// 公共中继默认作为共享池后备（R291）：开启时把公共中继注入为最低优先档后备。
    /// 显式给出的 `default`/公共 URL 不受此开关影响。
    pub public_relay_fallback: bool,
    /// 测试/私有部署注入公共后备地址集合；`None` 使用 iroh 官方 4 个公共地区地址。
    pub public_relay_urls: Option<Vec<String>>,
    /// R295：显式保留 loopback/unspecified 中继 URL 用于本机开发/测试（默认 false，通告与接收双侧过滤）。
    pub allow_loopback_relays: bool,
    /// 出站代理（R197）：中继、PKARR、发现服务等全部出站 HTTP(S) 共用。
    /// 默认直连；`NEXUS_RELAY_PROXY_FROM_ENV=1` 兼容等价于 `Env`。
    #[cfg(not(target_arch = "wasm32"))]
    pub egress_proxy: EgressProxy,
}

impl Config {
    /// 只在本机回环地址上通信，不连任何外部服务。用于测试。
    pub fn local_only() -> Self {
        Self { relay: Relay::Disabled, discovery: false, bind: Some(([127, 0, 0, 1], 0).into()), direct: true, scheduling: true, rendezvous: None, allow_virtual_direct: true, keepalive: None, public_relay_fallback: false, public_relay_urls: None, allow_loopback_relays: true, #[cfg(not(target_arch = "wasm32"))] egress_proxy: EgressProxy::Off }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            relay: Relay::Default,
            discovery: true,
            bind: None,
            direct: true,
            scheduling: true,
            #[cfg(not(target_arch = "wasm32"))]
            rendezvous: Some(rendezvous::DEFAULT_URL.to_string()),
            #[cfg(target_arch = "wasm32")]
            rendezvous: None,
            allow_virtual_direct: false,
            keepalive: None,
            public_relay_fallback: true,
            public_relay_urls: None,
            allow_loopback_relays: false,
            #[cfg(not(target_arch = "wasm32"))]
            egress_proxy: EgressProxy::Direct,
        }
    }
}

#[derive(Clone)]
struct CachedRpcConnection {
    conn: IrohConnection,
    generation: u64,
    /// 这条连接是本机拨出去的（true）还是对方连进来的（false）。
    /// 双边同时拨号的平局裁决（R253）按方向决定保留哪条。
    /// 浏览器节点不做平局裁决（见 `connect`），不编这个字段。
    #[cfg(not(target_arch = "wasm32"))]
    outbound: bool,
}

/// 一次拨号的完成通知：Ok 表示已连上并进缓存，Err 是给等待方的同一错误。
/// 浏览器节点不做 singleflight（见 `connect`），不编这套通知类型，省 WASM 体积。
#[cfg(not(target_arch = "wasm32"))]
type DialDone = tokio::sync::watch::Sender<Option<Result<(), String>>>;

/// 双边同时拨号的确定性裁决（R253）：node id 较小一方的出站连接胜出，
/// 两边算出的结论一致，最终只保留较小方 → 较大方这一条。
#[cfg(not(target_arch = "wasm32"))]
fn outbound_preferred(me: NodeId, peer: NodeId) -> bool {
    me.0 < peer.0
}

/// 新连接（方向 `new_outbound`）是否应取代已缓存的连接。
/// 同方向保留已有（先到先得，避免无谓切换）；方向不同时按平局裁决：
/// 胜出方向取代落败方向。
#[cfg(not(target_arch = "wasm32"))]
fn should_replace_cached(me: NodeId, peer: NodeId, cached_outbound: bool, new_outbound: bool) -> bool {
    cached_outbound != new_outbound && new_outbound == outbound_preferred(me, peer)
}

/// 虚拟网段缓存（R189）：（扫描时刻，本机虚拟地址，虚拟网段）。
type VirtualNetsCache =
    RefCell<Option<(std::time::Instant, Vec<std::net::IpAddr>, Vec<(std::net::IpAddr, u8)>)>>;

pub struct IrohTransport {
    ep: Endpoint,
    me: NodeId,
    /// 自建中继（启动时指定的，或网络的锚点）：它们总在本节点的地址提示里，哪怕还没连上。
    relay: RefCell<Vec<RelayUrl>>,
    /// 混用的公共中继（`--relay default` 展开的）：只作后备，不进自有中继的优先集（R182），
    /// 但要在 `relay ls` 里看得到。
    #[cfg(not(target_arch = "wasm32"))]
    fallback_relays: Vec<RelayUrl>,
    /// 连接配置中显式给出的公共候选（R291）：随配置替换。
    #[cfg(not(target_arch = "wasm32"))]
    config_fallback_relays: RefCell<Vec<RelayUrl>>,
    /// R291：开关开启时自动注入的公共后备地址（规范化去重后唯一来源）。
    #[cfg(not(target_arch = "wasm32"))]
    effective_public_fallback: Vec<RelayUrl>,
    /// R291：公共后备开关与已知公共 URL 集合（不随配置注入改变）。
    public_relay_fallback_enabled: bool,
    known_public_urls: Vec<RelayUrl>,
    /// 连接配置下发的中继候选及优先级（R127、R191）：随配置替换，按优先级排序。
    #[cfg(not(target_arch = "wasm32"))]
    pool_relays: RefCell<Vec<(RelayUrl, u8)>>,
    hints: RefCell<HashMap<NodeId, EndpointAddr>>,
    /// 复用到同一节点的连接，避免每次调用都重新握手。对方连过来的连接也放在这里：两台设备之间一条连接，
    /// 两个方向的请求都走它（M7.2：重启后地址变了的设备先连回来，另一边就不用再按新地址去连）。
    conns: RefCell<HashMap<NodeId, CachedRpcConnection>>,
    /// 正在拨号的 peer（R253 singleflight）：同一 peer 并发 connect 只拨一条，
    /// 其余等拨号结果后复用缓存。值是完成通知；拨号方被取消时条目残留，
    /// 等待方在拨号上限后清掉残留并重新竞争。浏览器节点不编（见 `connect`）。
    #[cfg(not(target_arch = "wasm32"))]
    dialing: RefCell<HashMap<NodeId, (u64, DialDone)>>,
    next_connection_generation: Cell<u64>,
    /// 缓存的 RPC 连接更新时递增：正在按旧地址拨号的调用可以立刻改走对方刚连回来的新连接。
    conn_epoch: tokio::sync::watch::Sender<u64>,
    /// 本机连出去的连接：对方也会在上面发请求，交给 `accept` 一起服务。
    /// 连进来的握手也在后台各自进行，完成后经同一条通道交给 `accept`：一个卡住或失败的握手
    /// 不会让后面的连接排队等它超时。
    own_tx: tokio::sync::mpsc::UnboundedSender<Ready>,
    own_rx: RefCell<Option<tokio::sync::mpsc::UnboundedReceiver<Ready>>>,
    /// 只经中继（浏览器）：地址提示里的 IP 地址用不上，留着反而让建立连接先在它们上面空等。
    relay_only: bool,
    /// 虚拟网卡地址可作直连候选（R189，`--allow-virtual-direct`）。默认关：
    /// 通告时不带本机虚拟地址，拨号时不用落在虚拟网段里的对端地址。
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    allow_virtual_direct: bool,
    /// R295：显式允许 loopback/unspecified 中继 URL（默认 false：通告与接收双侧过滤）。
    allow_loopback_relays: bool,
    /// 虚拟网段缓存（R189）：接口扫描读 sysfs，5 秒内复用。
    /// 内容是（本机虚拟地址，虚拟网段）。
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    virtual_nets_cache: VirtualNetsCache,
    /// 测试升级后连不上网络时的回滚（M7.3，`NEXUS_TEST_NO_NETWORK`）：端点照常建，但不连任何设备、不接受任何连接。
    offline: bool,
    scheduling: bool,
    /// 按流量计费的本机地址（M5.2），最近一次查看接口时定下的。
    metered_ips: RefCell<std::collections::BTreeSet<std::net::IpAddr>>,
    /// 碰头服务池（R130）：启动时指定的加上连接配置下发的。
    #[cfg(not(target_arch = "wasm32"))]
    rendezvous: RefCell<pool::RendezvousPool>,
    #[cfg(not(target_arch = "wasm32"))]
    fixed_rendezvous: Vec<String>,
    #[cfg(not(target_arch = "wasm32"))]
    peer_lookup: peer_lookup::PeerLookup,
    #[cfg(not(target_arch = "wasm32"))]
    transit: transit::Transit,
    #[cfg(not(target_arch = "wasm32"))]
    admission: pool::Admission,
    /// 中继候选的健康状态（R127），后台任务维护。
    #[cfg(not(target_arch = "wasm32"))]
    health: std::sync::Arc<std::sync::Mutex<pool::RelayHealth>>,
    /// 解析后的出站代理（R197）：`None` 直连。发现/推送/探测/健康检查共用。
    #[cfg(not(target_arch = "wasm32"))]
    egress_proxy: Option<egress_proxy::ProxyEndpoint>,
}

/// R253/R290：singleflight 拨号清理守卫。拨号方 future 被外层超时取消时也移除
/// `dialing` 条目并唤醒等待方，避免残留条目让后续连接永远等待已取消的拨号。
#[cfg(not(target_arch = "wasm32"))]
struct DialCleanup<'a> {
    dialing: &'a std::cell::RefCell<HashMap<NodeId, (u64, DialDone)>>,
    to: NodeId,
    gen: u64,
    tx: Option<DialDone>,
}

#[cfg(not(target_arch = "wasm32"))]
impl DialCleanup<'_> {
    fn finish(&mut self, outcome: Result<(), String>) {
        if let Some(tx) = self.tx.take() {
            if let Ok(mut dialing) = self.dialing.try_borrow_mut() {
                if dialing.get(&self.to).is_some_and(|(cur, _)| *cur == self.gen) {
                    dialing.remove(&self.to);
                }
            }
            let _ = tx.send(Some(outcome));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for DialCleanup<'_> {
    fn drop(&mut self) {
        self.finish(Err("拨号已取消或已超时".into()));
    }
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl IrohTransport {
    /// 握手完成的连进来的连接：按协议分流；转接、不认识的协议在这里处理掉，返回 `None`。
    fn admit(&self, conn: IrohConnection) -> Option<(IrohConn, Proto)> {
        #[cfg(not(target_arch = "wasm32"))]
        self.track_relay_connection(&conn);
        #[cfg(not(target_arch = "wasm32"))]
        conn_diag::watch(&conn, "in");
        #[cfg(not(target_arch = "wasm32"))]
        if conn.alpn() == transit::TRANSIT_ALPN {
            let remote = NodeId(*conn.remote_id().as_bytes());
            if self.transit.is_member(remote) {
                tokio::spawn(self.transit.clone().run_link(conn, remote, false));
            } else {
                conn_diag::incoming_rejected(Some(remote), "转接连接：对方不是本网络成员");
                conn.close(1u32.into(), b"not a member");
            }
            return None;
        }
        let Some(proto) = Proto::from_alpn(conn.alpn()) else {
            #[cfg(not(target_arch = "wasm32"))]
            conn_diag::incoming_rejected(
                Some(NodeId(*conn.remote_id().as_bytes())),
                &format!("不认识的协议 {}（对方版本可能不同）", String::from_utf8_lossy(conn.alpn())),
            );
            return None;
        };
        let remote = NodeId(*conn.remote_id().as_bytes());
        if proto == Proto::Rpc {
            // 对方连过来的：本机到它没有可用的连接时，之后的请求也走这条。
            // 双边同时拨号时按平局裁决（R253）：入站是胜出方向才取代已缓存的出站，
            // 落败的入站只服务、不进缓存，避免两条连接反复互相取代。
            #[cfg(not(target_arch = "wasm32"))]
            let replace = self.conns.borrow().get(&remote).is_none_or(|c| {
                c.conn.close_reason().is_some() || should_replace_cached(self.me, remote, c.outbound, false)
            });
            #[cfg(target_arch = "wasm32")]
            let replace = self.conns.borrow().get(&remote).is_none_or(|c| c.conn.close_reason().is_some());
            if replace {
                self.cache_rpc_connection(remote, conn.clone(), false);
            }
        }
        Some((IrohConn { conn, remote, scheduling: self.scheduling }, proto))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn track_relay_connection(&self, conn: &IrohConnection) {
        self.health.lock().unwrap_or_else(|e| e.into_inner())
            .connections.insert(conn.stable_id(), conn.weak_handle());
    }

    fn cache_rpc_connection(&self, peer: NodeId, conn: IrohConnection, #[cfg_attr(target_arch = "wasm32", allow(unused_variables))] outbound: bool) -> Option<CachedRpcConnection> {
        let mut connections = self.conns.borrow_mut();
        if connections.get(&peer).is_some_and(|old| old.conn.stable_id() == conn.stable_id()) {
            return None;
        }
        let generation = self.next_connection_generation.get() + 1;
        self.next_connection_generation.set(generation);
        let replaced = connections.insert(
            peer,
            CachedRpcConnection {
                conn,
                generation,
                #[cfg(not(target_arch = "wasm32"))]
                outbound,
            },
        );
        drop(connections);
        self.conn_epoch.send_modify(|v| *v += 1);
        replaced
    }

    /// `seed` 是设备私钥。
    pub async fn bind(seed: [u8; 32], config: Config) -> io::Result<Self> {
        let mut builder = if config.discovery {
            Endpoint::builder(presets::N0)
        } else {
            Endpoint::builder(presets::Minimal)
        };
        #[allow(unused_mut)]
        let mut alpns: Vec<Vec<u8>> = Proto::ALL.iter().map(|p| p.alpn().to_vec()).collect();
        #[cfg(not(target_arch = "wasm32"))]
        alpns.push(transit::TRANSIT_ALPN.to_vec());
        builder = builder.secret_key(SecretKey::from_bytes(&seed)).alpns(alpns);
        // R292：中继拨号/地址解析不走 Android active-network 假 DNS；socket 保护/绑定由
        // vendor iroh-relay 的拨号钩子执行，失败 fail-closed。
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Some(resolver) = egress_guard::iroh_dns_resolver() {
                builder = builder.dns_resolver(resolver);
            }
            builder = builder.relay_dial_socket_hook(egress_guard::relay_dial_socket_hook());
        }
        #[cfg(not(target_arch = "wasm32"))]
        let transit = transit::Transit::new();
        #[cfg(not(target_arch = "wasm32"))]
        {
            builder = builder.add_custom_transport(std::sync::Arc::new(transit.clone()));
        }
        // 多路径（M5.1）：桌面默认每条路径每秒一次心跳，5 秒没有回应就放弃这条路径。
        // 路径断了不靠它发现（丢的包在别的路径上重传），它让空闲的路径保持打开、让死掉的路径及时关掉。
        // R281：移动端电源模式由 `Config::keepalive` 注入分档值，走 vendored iroh 的放宽接口
        // （上游 builder 默认把路径心跳钳在 5s、空闲钳在 15s）；桌面 `None` 保持原样。
        let mut quic = QuicTransportConfig::builder();
        quic = match config.keepalive {
            Some(k) => quic
                .default_path_keep_alive_interval_relaxed(k.path_keep_alive)
                .default_path_max_idle_timeout_relaxed(k.path_idle_timeout)
                .keep_alive_interval(k.connection_keep_alive)
                .max_idle_timeout(Some(
                    iroh::endpoint::IdleTimeout::try_from(k.connection_idle_timeout).map_err(io_err)?,
                )),
            None => {
                let (keep_alive, idle_timeout) = default_path_timeouts(config.direct);
                quic.default_path_keep_alive_interval(keep_alive)
                    .default_path_max_idle_timeout(idle_timeout)
            }
        };
        if config.scheduling {
            // 默认的拥塞控制（CUBIC）一直加大发送量直到丢包，排队就推到了瓶颈处的缓冲里：
            // 大下载时终端的每个字都要排在几百毫秒的队尾。BBR 按测得的带宽和最小时延发送，队列留在本端，
            // 在本端再按流的优先级发。
            // R185：手机网络的随机丢包常超过 BBRv3 默认的 2% 门限，会被当成拥塞而大幅降速。
            // 门限提到 10%（`NEXUS_BBR_LOSS_THRESH` 可调），真正的拥塞仍由带宽/时延模型识别。
            let mut bbr = noq_proto::congestion::Bbr3Config::default();
            bbr.loss_thresh(bbr_loss_thresh());
            quic = quic.congestion_controller_factory(std::sync::Arc::new(bbr));
        }
        builder = builder.transport_config(quic.build());
        // 浏览器节点没有候选池/公共后备注入：known_public 恒空，公共中继的
        // 识别只靠 canonical_public_relay（Relay::Custom 分类与通告剥离都走它）。
        #[cfg(not(target_arch = "wasm32"))]
        let known_public: Vec<RelayUrl> = {
            let public_raw = config.public_relay_urls.clone().unwrap_or_else(public_relay_urls);
            parse_pool_urls(&public_raw).unwrap_or_default()
        };
        #[cfg(target_arch = "wasm32")]
        let known_public: Vec<RelayUrl> = Vec::new();
        let mut relay = Vec::new();
        #[allow(unused_mut, unused_variables)]
        let mut fallback_relays: Vec<RelayUrl> = Vec::new();
        builder = match &config.relay {
            Relay::Default => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    // R291：显式 default（或纯公共）仍保留全部公共中继；注入地址集合是唯一来源。
                    fallback_relays = known_public.clone();
                    if config.public_relay_urls.is_some() {
                        let map = iroh::RelayMap::from_iter(fallback_relays.iter().map(|u| (*relay_config_for(u)).clone()));
                        builder.relay_mode(if fallback_relays.is_empty() { RelayMode::Disabled } else { RelayMode::Custom(map) })
                    } else {
                        builder.relay_mode(RelayMode::Default)
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    builder.relay_mode(RelayMode::Default)
                }
            }
            Relay::Disabled => builder.relay_mode(RelayMode::Disabled),
            Relay::Custom(url) => {
                let url: RelayUrl = url.parse().map_err(|e| io_err(format!("中继地址无效：{e}")))?;
                let canonical = canonical_public_relay(&url.to_string());
                if canonical.is_some() || known_public.contains(&url) {
                    fallback_relays.push(url.clone());
                } else {
                    relay.push(url.clone());
                }
                // 自建中继（锚点）不提供 QUIC 地址探测：不登记它，否则启动时要等探测超时（3 秒）
                // 才选定它为本端的中继，这期间别人经它连不上本端。
                builder.relay_mode(RelayMode::Custom(iroh::RelayMap::from(iroh::RelayConfig::new(url, None))))
            }
            #[cfg(not(target_arch = "wasm32"))]
            Relay::Pool(urls) => {
                let (own, fallback, _configs) = classify_pool(urls, &known_public)?;
                relay = own;
                fallback_relays = fallback;
                builder.relay_mode(RelayMode::Disabled)
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let (over_limit, effective_public_fallback) = {
            let implicit = if config.public_relay_fallback && !matches!(config.relay, Relay::Disabled) {
                known_public.clone()
            } else {
                Vec::new()
            };
            let local_pairs: Vec<(RelayUrl, u8)> = relay.iter().map(|u| (u.clone(), 0)).collect();
            let mut all_fallback = fallback_relays.clone();
            for url in &implicit {
                if !all_fallback.contains(url) && !relay.contains(url) {
                    all_fallback.push(url.clone());
                }
            }
            let (own_active, fallback_active, over) = pool::select_pool(&[], &local_pairs, &all_fallback);
            relay = own_active.iter().map(|(u, _)| u.clone()).collect();
            fallback_relays = fallback_active.clone();
            if matches!(config.relay, Relay::Pool(_)) {
                let active: Vec<RelayUrl> = relay.iter().cloned().chain(fallback_relays.iter().cloned()).collect();
                if active.is_empty() {
                    builder = builder.relay_mode(RelayMode::Disabled);
                } else {
                    let map = iroh::RelayMap::from_iter(active.iter().map(|u| (*relay_config_for(u)).clone()));
                    builder = builder.relay_mode(RelayMode::Custom(map));
                }
            }
            (over, implicit)
        };
        // 浏览器里本来就只有中继。
        #[cfg(not(target_arch = "wasm32"))]
        if !config.direct {
            builder = builder.clear_ip_transports();
        } else if let Some(addr) = config.bind {
            builder = builder.clear_ip_transports().bind_addr(addr).map_err(io_err)?;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let egress_proxy;
        #[cfg(not(target_arch = "wasm32"))]
        {
            // 出站代理（R197）：一个配置收拢中继、PKARR 与发现服务。
            // 解析失败在这里明确报错，不静默直连；TLS 校验不关。
            egress_proxy = config.egress_proxy.resolve()?;
            if let Some(proxy) = &egress_proxy {
                builder = builder.proxy_url(proxy.url());
            }
            let extra_roots = load_extra_ca_roots();
            if !extra_roots.is_empty() {
                builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::embedded().with_extra_roots(extra_roots));
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let peer_lookup = peer_lookup::PeerLookup::new(egress_proxy.clone());
        let offline = std::env::var_os("NEXUS_TEST_NO_NETWORK").is_some();
        #[cfg(not(target_arch = "wasm32"))]
        if !offline {
            builder = builder.address_lookup(peer_lookup.clone());
        }
        let ep = builder.bind().await.map_err(io_err)?;
        let me = NodeId(*ep.id().as_bytes());
        let (own_tx, own_rx) = tokio::sync::mpsc::unbounded_channel();
        #[cfg(not(target_arch = "wasm32"))]
        let fixed_rendezvous: Vec<String> = config.rendezvous.iter().cloned().collect();
        #[cfg(not(target_arch = "wasm32"))]
        let rendezvous = {
            if !offline {
                peer_lookup.set_urls(&ep, &fixed_rendezvous)?;
            }
            let mut p = pool::RendezvousPool { proxy: egress_proxy.clone(), ..Default::default() };
            for url in &fixed_rendezvous {
                p.slots.push(pool::RendezvousSlot { url: url.clone(), client: rendezvous::Client::new(url, &ep)?, ok_at: None, error: None });
            }
            RefCell::new(p)
        };
        #[cfg(not(target_arch = "wasm32"))]
        transit.set_me(me);
        #[cfg(not(target_arch = "wasm32"))]
        transit.set_allow_virtual_direct(config.allow_virtual_direct);
        // R183：UDP 转接会话就绪后把路径告诉 iroh（两端都做：只有连接的 QUIC 客户端能开新路径）。
        #[cfg(not(target_arch = "wasm32"))]
        {
            let ep = ep.clone();
            let t = transit.clone();
            tokio::spawn(async move {
                let notify = t.ready_notified();
                loop {
                    let notified = notify.notified();
                    for (via, peer) in t.take_udp_ready() {
                        let Ok(id) = iroh::EndpointId::from_bytes(&peer.0) else { continue };
                        let addr = EndpointAddr::new(id).with_addrs([iroh::TransportAddr::Custom(transit::transit_udp_addr(via, peer))]);
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), ep.nexus_add_remote_addr(addr)).await;
                    }
                    if ep.is_closed() {
                        return;
                    }
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), notified).await;
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        let health = {
            let h = std::sync::Arc::new(std::sync::Mutex::new(pool::RelayHealth {
                // 启动参数指定的中继优先级为 0（R191）。
                configured: relay.iter().map(|u| (u.clone(), 0)).collect(),
                fallback: fallback_relays.clone(),
                over_limit: over_limit.clone(),
                inserted: relay.iter().cloned().chain(fallback_relays.iter().cloned()).collect(),
                hot_standby: std::env::var_os("NEXUS_RELAY_HOT_STANDBY").is_some_and(|value| value == "1"),
                ..Default::default()
            }));
            let initial_pool: Vec<RelayUrl> = relay.iter().cloned().chain(fallback_relays.iter().cloned()).collect();
            if tokio::runtime::Handle::try_current().is_ok() {
                // 立即 pin 全部初始活跃中继（R288），不必等监控第一拍。
                ep.nexus_set_pool_relays(initial_pool.clone(), relay.clone()).await;
                ep.nexus_set_own_relays(relay.clone());
                tokio::spawn(pool::monitor_relays(ep.clone(), h.clone(), egress_proxy.clone()));
                tokio::spawn(conn_diag::watch_home_relay(ep.clone()));
            }
            h
        };
        Ok(Self {
            ep,
            me,
            relay: RefCell::new(relay),
            #[cfg(not(target_arch = "wasm32"))]
            fallback_relays,
            #[cfg(not(target_arch = "wasm32"))]
            config_fallback_relays: RefCell::default(),
            #[cfg(not(target_arch = "wasm32"))]
            effective_public_fallback,
            public_relay_fallback_enabled: config.public_relay_fallback,
            known_public_urls: known_public,
            #[cfg(not(target_arch = "wasm32"))]
            pool_relays: RefCell::default(),
            hints: RefCell::default(),
            conns: RefCell::default(),
            #[cfg(not(target_arch = "wasm32"))]
            dialing: RefCell::default(),
            next_connection_generation: Cell::new(0),
            conn_epoch: tokio::sync::watch::channel(0).0,
            own_tx,
            own_rx: RefCell::new(Some(own_rx)),
            relay_only: !config.direct,
            allow_virtual_direct: config.allow_virtual_direct,
            allow_loopback_relays: config.allow_loopback_relays,
            virtual_nets_cache: RefCell::default(),
            offline,
            scheduling: config.scheduling,
            metered_ips: RefCell::default(),
            #[cfg(not(target_arch = "wasm32"))]
            rendezvous,
            #[cfg(not(target_arch = "wasm32"))]
            fixed_rendezvous,
            #[cfg(not(target_arch = "wasm32"))]
            peer_lookup,
            #[cfg(not(target_arch = "wasm32"))]
            transit,
            #[cfg(not(target_arch = "wasm32"))]
            admission: pool::Admission::default(),
            #[cfg(not(target_arch = "wasm32"))]
            health,
            #[cfg(not(target_arch = "wasm32"))]
            egress_proxy,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn sync_health(&self) {
        // R288/R291：配置候选优先于本地启动参数/锚点，按确定性顺序在 16 条上限内
        // 选取；公共后备预留名额，超出上限的候选记入 over_limit 供诊断列出。
        let config: Vec<(RelayUrl, u8)> = self.pool_relays.borrow().clone();
        let local: Vec<(RelayUrl, u8)> = self.relay.borrow().iter().map(|u| (u.clone(), 0)).collect();
        let mut fallback = self.fallback_relays.clone();
        for url in self.config_fallback_relays.borrow().iter().chain(self.effective_public_fallback.iter()) {
            if !fallback.contains(url) {
                fallback.push(url.clone());
            }
        }
        let (own, fb, mut over) = pool::select_pool(&config, &local, &fallback);
        for c in &mut over {
            // 本地启动参数/锚点候选（fixed 来源）即使超出上限也明确标成 fixed，
            // 供诊断区分“超限的是启动参数”还是“配置池候选”。
            if !c.fixed && self.relay.borrow().contains(&c.url) {
                c.fixed = true;
            }
        }
        let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        h.configured = own;
        h.fallback = fb;
        h.over_limit = over;
    }

    /// R288/R291：当前应保持连接（pin）的中继（活跃自有+公共后备，去掉
    /// 已隔离的）。公共后备只保持中继连接待命，不在此开 QUIC path。
    #[cfg(not(target_arch = "wasm32"))]
    fn active_pool_urls(&self) -> Vec<RelayUrl> {
        let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<RelayUrl> = Vec::new();
        for url in h.configured.iter().map(|(u, _)| u).chain(h.fallback.iter()) {
            if !h.quarantined.contains_key(url) && !out.contains(url) {
                out.push(url.clone());
            }
        }
        out
    }

    /// R291：当前活跃自有中继 URL（公共后备不参与自有优先档）。
    /// 同时是池 path 集合：只有 configured 健康中继在每条连接上常开
    /// path，公共后备/已隔离中继不开，配额留给直连/custom 路径；
    /// 自有全失效时 standby 机制按需打开一条后备 path。
    #[cfg(not(target_arch = "wasm32"))]
    fn active_own_urls(&self) -> Vec<RelayUrl> {
        let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (url, _) in h.configured.iter() {
            if !h.quarantined.contains_key(url) && !out.contains(url) {
                out.push(url.clone());
            }
        }
        out
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn apply_own_relay_priority(&self) {
        self.ep.nexus_set_own_relays(self.active_own_urls());
    }

    #[cfg(target_arch = "wasm32")]
    fn sync_health(&self) {}

    /// 等到连上至少一个中继（网页节点的载入进度用，R179）。超时由调用方决定。
    pub async fn relay_online(&self) {
        self.ep.online().await
    }

    /// 最近一次连中继失败的原因（没有失败过时为 `None`）。
    pub fn relay_error(&self) -> Option<String> {
        self.ep.home_relay_status().get().iter().find_map(|s| s.last_error().map(|e| e.to_string()))
    }

    /// Prevalidate a second relay on active QUIC connections. Default is on-demand.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_relay_hot_standby(&self, enabled: bool) {
        self.health.lock().unwrap_or_else(|e| e.into_inner()).hot_standby = enabled;
    }

    /// 启动参数里的额外碰头服务（`daemon --rendezvous` 给出多个时，R130）。
    #[cfg(not(target_arch = "wasm32"))]
    pub fn add_fixed_rendezvous(&mut self, url: &str) -> io::Result<()> {
        if self.fixed_rendezvous.iter().any(|u| u == url) {
            return Ok(());
        }
        let client = rendezvous::Client::new(url, &self.ep)?;
        if !self.offline {
            let mut wanted: Vec<_> = self.rendezvous.borrow().slots.iter().map(|s| s.url.clone()).collect();
            wanted.push(url.to_string());
            self.peer_lookup.set_urls(&self.ep, &wanted)?;
        }
        self.fixed_rendezvous.push(url.to_string());
        self.rendezvous.borrow_mut().slots.push(pool::RendezvousSlot { url: url.to_string(), client, ok_at: None, error: None });
        Ok(())
    }

    /// R183：本机作为转接节点开 UDP 端口。`public` 为空时公布本机已知的地址（含经中继探测到的公网地址）加这个端口，并定期刷新。
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn serve_transit_udp(&self, bind: SocketAddr, public: Vec<SocketAddr>) -> io::Result<SocketAddr> {
        let auto = public.is_empty();
        let local = self.transit.serve_udp(bind, public).await?;
        if auto {
            let ep = self.ep.clone();
            let t = self.transit.clone();
            let port = local.port();
            let allow_virtual = self.allow_virtual_direct;
            tokio::spawn(async move {
                loop {
                    // R189：转接数据面的公布地址同样不带虚拟网卡地址。
                    let nets = if allow_virtual { Vec::new() } else { metered::virtual_nets(&metered::scan()) };
                    let mut addrs: Vec<SocketAddr> = ep
                        .addr()
                        .ip_addrs()
                        .map(|a| SocketAddr::new(a.ip(), port))
                        .filter(|a| !metered::in_virtual_net(a.ip(), &nets))
                        .collect();
                    if !local.ip().is_unspecified() {
                        addrs.push(local);
                    }
                    addrs.sort();
                    addrs.dedup();
                    if !addrs.is_empty() {
                        t.set_udp_public(addrs);
                    }
                    if ep.is_closed() {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            });
        }
        Ok(local)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn transit_udp_public(&self) -> Vec<SocketAddr> {
        self.transit.udp_public()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn admission(&self) -> pool::Admission {
        self.admission.clone()
    }

    /// 到 `node` 的转接连接（R132）：没有时用已知的地址提示建立。
    #[cfg(not(target_arch = "wasm32"))]
    async fn ensure_transit_link(&self, node: NodeId) -> io::Result<()> {
        if self.transit.has_link(node) {
            return Ok(());
        }
        let id = iroh::EndpointId::from_bytes(&node.0).map_err(io_err)?;
        let mut addr = self.hint_addr(node).unwrap_or_else(|| EndpointAddr::new(id));
        // 转接连接本身不能再经转接（最多一个中间节点）。
        addr.addrs.retain(|a| !matches!(a, iroh::TransportAddr::Custom(_)));
        let conn = tokio::time::timeout(
            TRANSIT_CONNECT_TIMEOUT,
            self.ep.connect(addr, transit::TRANSIT_ALPN),
        )
        .await
        .map_err(|_| io_err("转接连接超时"))?
        .map_err(io_err)?;
        let t = self.transit.clone();
        tokio::spawn(t.run_link(conn, node, true));
        for _ in 0..50 {
            if self.transit.has_link(node) {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Err(io_err("转接连接没有建立"))
    }

    /// 本机虚拟地址与虚拟网段（R189）：默认排除时通告与拨号都绕开。开关打开或浏览器里为空。
    fn virtual_filter(&self) -> (Vec<std::net::IpAddr>, Vec<(std::net::IpAddr, u8)>) {
        #[cfg(not(target_arch = "wasm32"))]
        if !self.allow_virtual_direct {
            if let Some((at, own, nets)) = &*self.virtual_nets_cache.borrow() {
                if at.elapsed() < std::time::Duration::from_secs(5) {
                    return (own.clone(), nets.clone());
                }
            }
            let ifaces = metered::scan();
            let own = metered::own_virtual_addrs(&ifaces);
            let nets = metered::virtual_nets(&ifaces);
            *self.virtual_nets_cache.borrow_mut() = Some((std::time::Instant::now(), own.clone(), nets.clone()));
            return (own, nets);
        }
        (Vec::new(), Vec::new())
    }

    /// 本机自己配置的中继（wasm 只有启动时那一个；原生含配置池候选）。
    fn own_relay_urls(&self) -> Vec<RelayUrl> {
        #[cfg(target_arch = "wasm32")]
        {
            self.relay.borrow().clone()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            let mut out: Vec<RelayUrl> = h.configured.iter().map(|(u, _)| u.clone()).collect();
            for u in self.relay.borrow().iter() {
                if !out.contains(u) {
                    out.push(u.clone());
                }
            }
            out
        }
    }

    /// 取对端的地址提示，拨号前再剥一次虚拟网段地址（R189）：
    /// hint 入库后隧道才起来时，入库时的过滤看不见新接口。
    fn hint_addr(&self, node: NodeId) -> Option<EndpointAddr> {
        let mut addr = self.hints.borrow().get(&node).cloned()?;
        strip_unusable_relays(&mut addr, self.allow_loopback_relays, &self.own_relay_urls());
        strip_virtual_addrs(&mut addr, &self.virtual_filter().1);
        // R291：hint 只通告自有中继，公共后备不进 hint（见 current_addr）；
        // 接收端在拨号时自行补齐——但只在 hint 里的中继本机已确认全部失效
        // （隔离中，或候选连接已断且有错误）时才补，避免自有中继健康时
        // 拨号先绕道公共后备。补齐只作用于本次拨号地址，不回写 hint。
        #[cfg(not(target_arch = "wasm32"))]
        {
            let hint_relays: Vec<RelayUrl> = addr
                .addrs
                .iter()
                .filter_map(|a| match a {
                    iroh::TransportAddr::Relay(u) => Some(u.clone()),
                    _ => None,
                })
                .collect();
            if !hint_relays.is_empty() {
                let (failed, supplement) = {
                    let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
                    let mut failed: Vec<RelayUrl> = h.quarantined.keys().cloned().collect();
                    for status in self.ep.nexus_relay_pool_status().get() {
                        if h.is_candidate(status.url())
                            && !status.is_connected()
                            && status.last_error().is_some()
                            && !failed.contains(status.url())
                        {
                            failed.push(status.url().clone());
                        }
                    }
                    let supplement: Vec<RelayUrl> = h
                        .fallback
                        .iter()
                        .filter(|u| !h.quarantined.contains_key(*u) && !hint_relays.contains(u))
                        .cloned()
                        .collect();
                    (failed, supplement)
                };
                if should_supplement_fallback(&hint_relays, &failed) {
                    for url in supplement {
                        addr = addr.with_relay_url(url);
                    }
                }
            }
        }
        // 只经中继的节点（浏览器）拨号地址里一个中继都没有时，补上自己
        // 配置的中继：对端可能就在同一个中继上，只是 hint 里的 loopback
        // 中继在通告侧被 R295 剥掉（anchor-dev 默认配置）。不补则拨号
        // 地址为空集，连接永远建不起来。
        if self.relay_only && !addr.addrs.iter().any(|a| a.is_relay()) {
            for url in self.own_relay_urls() {
                addr = addr.with_relay_url(url);
            }
        }
        Some(addr)
    }

    /// 本端点当前的完整地址。直连地址在没有外部服务时也包含绑定的本地套接字。
    fn current_addr(&self) -> EndpointAddr {
        let mut addr = self.ep.addr();
        // R291：地址提示只通告自有/configured 中继，不通告公共后备。
        // 公共后备是人人可知的默认池，接收端拨号时自行补齐（见 hint_addr）；
        // 写进 hint 只会撑长邀请码，并让按集合序取第一个中继的入口
        // （网页登录 hint_relay）绕道字母序靠前的公共地区中继。
        // 例外：完全没有自有中继时通告单个后备（优先当前 home），
        // 否则纯公共节点 hint 里一个中继都没有、入口无从拨号。
        #[cfg(target_arch = "wasm32")]
        {
            let own: Vec<RelayUrl> = self.relay.borrow().clone();
            if own.is_empty() {
                // ep.addr() 里至多带当前 home 一个中继；无自有时原样保留它。
            } else {
                strip_public_fallback_relays(&mut addr, &self.known_public_urls, None);
                for url in own {
                    addr = addr.with_relay_url(url);
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (own, fallback): (Vec<RelayUrl>, Vec<RelayUrl>) = {
                let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
                (
                    h.configured.iter().map(|(u, _)| u.clone()).collect(),
                    h.fallback.clone(),
                )
            };
            let home = self
                .ep
                .home_relay_status()
                .get()
                .into_iter()
                .find(|s| s.is_connected())
                .map(|s| s.url().clone());
            let advertised = select_advertised_relays(&own, &fallback, home.as_ref());
            let keep_fallback = if own.is_empty() { advertised.first() } else { None };
            strip_public_fallback_relays(&mut addr, &fallback, keep_fallback);
            // ep.addr() 可能带一个已不在池内的公共 home；known_public 兜底再剥一次。
            strip_public_fallback_relays(&mut addr, &self.known_public_urls, keep_fallback);
            for url in advertised {
                addr = addr.with_relay_url(url);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        for sock in self.ep.bound_sockets() {
            if !sock.ip().is_unspecified() {
                addr = addr.with_ip_addr(sock);
            }
        }
        // R295：通告侧同样过滤 loopback/unspecified relay URL（与接收侧共用 relay_url_is_loopback）。
        strip_unusable_relays(&mut addr, self.allow_loopback_relays, &[]);
        // R189/R295：不通告本机虚拟网卡上的地址（含 EasyTier tun），按本机虚拟地址与虚拟网段兜底过滤。
        let (own, nets) = self.virtual_filter();
        #[cfg(target_arch = "wasm32")]
        let _ = &own;
        #[cfg(not(target_arch = "wasm32"))]
        if !own.is_empty() {
            addr.addrs.retain(|a| !matches!(a, iroh::TransportAddr::Ip(s) if own.contains(&s.ip())));
        }
        strip_virtual_addrs(&mut addr, &nets);
        addr
    }
}

// 转接状态只在原生构建里有（网页节点没有转接）。
#[cfg(not(target_arch = "wasm32"))]
impl Drop for IrohTransport {
    fn drop(&mut self) {
        // endpoint 关闭时通知所有后台 spawn 任务（run_link、UDP BIND retry 等）尽快退出。
        // 不阻塞 drop（Notify::notify_waiters 是即时的），具体清理逻辑由各 spawn 的循环检查处理。
        self.transit.shutdown();
    }
}

/// 发起连接的超时（原生构建）。浏览器里的 wasm 没有 tokio 的计时器（std 时间未实现，会 panic），
/// 网页节点只经中继的 WebSocket 连接，由浏览器自己的超时兜底，这里不加。
async fn dial_timeout<F: std::future::Future>(dur: std::time::Duration, fut: F) -> Result<F::Output, ()> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::time::timeout(dur, fut).await.map_err(|_| ())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = dur;
        Ok(fut.await)
    }
}

/// R295：去掉 loopback/unspecified relay URL（复用 `nexus_fabric::relay_url_is_loopback`）。
/// 例外：与本机自己配置的中继相同的 loopback 中继保留——剥离的理由是
/// 「对端的 loopback 不是我的 loopback」，而这个中继本机正连着、确定可达；
/// 浏览器经 anchor-dev 的 localhost 中继登记时，hint 里只有它，剥掉就无路可拨。
fn strip_unusable_relays(addr: &mut EndpointAddr, allow_loopback: bool, keep: &[RelayUrl]) {
    if !allow_loopback {
        addr.addrs.retain(|a| !matches!(
            a,
            iroh::TransportAddr::Relay(u)
                if nexus_fabric::relay_url_is_loopback(u.as_str()) && !keep.contains(u)
        ));
    }
}

/// R291：hint 通告哪些中继。自有/configured 全部通告（含暂时隔离的，
/// 恢复后对端照旧能找到）；公共后备不通告。没有自有时通告单个后备：
/// 优先当前 home，否则后备表第一个——纯公共节点的 hint 不能没有中继。
/// （wasm 节点无池健康状态，current_addr 直接保留 ep.addr() 的 home。）
#[cfg(not(target_arch = "wasm32"))]
fn select_advertised_relays(
    own: &[RelayUrl],
    fallback: &[RelayUrl],
    home: Option<&RelayUrl>,
) -> Vec<RelayUrl> {
    if !own.is_empty() {
        return own.to_vec();
    }
    match home.filter(|u| fallback.contains(u)).or_else(|| fallback.first()) {
        Some(url) => vec![url.clone()],
        None => Vec::new(),
    }
}

/// R291：剥掉地址里的公共后备中继（在 `fallback` 表内、或规范化后是
/// iroh 公共中继），`keep` 是无自有时唯一通告的那个后备，不剥。
fn strip_public_fallback_relays(
    addr: &mut EndpointAddr,
    fallback: &[RelayUrl],
    keep: Option<&RelayUrl>,
) {
    addr.addrs.retain(|a| match a {
        iroh::TransportAddr::Relay(u) => {
            Some(u) == keep || !(fallback.contains(u) || is_public_relay(u))
        }
        _ => true,
    });
}

/// R291：拨号补齐判定。hint 里有中继且本机已确认它们全部失效时，
/// 才把本机公共后备补进拨号地址；hint 无中继（对端直连/禁用中继）
/// 或任一 hint 中继未确认失效时不补，避免健康自有中继被公共后备抢先。
#[cfg(not(target_arch = "wasm32"))]
fn should_supplement_fallback(hint_relays: &[RelayUrl], failed: &[RelayUrl]) -> bool {
    !hint_relays.is_empty() && hint_relays.iter().all(|u| failed.contains(u))
}

/// R295：接收侧一次性过滤（loopback relay + virtual_direct=false 时的虚拟网段 IP），供 add_hint 与单测共用。
fn filter_hint_addrs(addr: &mut EndpointAddr, nets: &[(std::net::IpAddr, u8)], allow_loopback: bool, keep: &[RelayUrl]) {
    strip_unusable_relays(addr, allow_loopback, keep);
    strip_virtual_addrs(addr, nets);
}

/// 去掉落在虚拟网段里的 IP 地址（R189）；中继与自定义传输地址不动。
fn strip_virtual_addrs(addr: &mut EndpointAddr, nets: &[(std::net::IpAddr, u8)]) {
    #[cfg(not(target_arch = "wasm32"))]
    if !nets.is_empty() {
        addr.addrs.retain(|a| !matches!(a, iroh::TransportAddr::Ip(s) if metered::in_virtual_net(s.ip(), nets)));
    }
    #[cfg(target_arch = "wasm32")]
    let _ = (addr, nets);
}

impl IrohTransport {
    fn cached_live(&self, to: NodeId) -> Option<IrohConn> {
        let cached = self.conns.borrow().get(&to).cloned();
        if let Some(cached) = cached {
            if cached.conn.close_reason().is_none() {
                return Some(IrohConn { conn: cached.conn, remote: to, scheduling: self.scheduling });
            }
            self.conns.borrow_mut().remove(&to);
        }
        None
    }

    async fn dial(&self, to: NodeId, proto: Proto) -> io::Result<IrohConn> {
        let id = iroh::EndpointId::from_bytes(&to.0).map_err(io_err)?;
        let addr = self.hint_addr(to).unwrap_or_else(|| EndpointAddr::new(id));
        let conn = if proto == Proto::Rpc {
            // 15 秒兜底：网络黑洞、NAT 限制、对端 crash 未清理等场景下，
            // dial 的 QUIC 握手不会自然超时（iroh 默认 timeout 依赖 QUIC 层 keepalive，
            // 对完全静默的黑洞不起作用），必须显式加时间上限。
            let mut epoch = self.conn_epoch.subscribe();
            let dial = self.ep.connect(addr, proto.alpn());
            tokio::pin!(dial);
            // async 块返回 io::Result<IrohConnection>（即 iroh::endpoint::Connection，
            // 本文件顶部 alias 为 IrohConnection；nexus_fabric::Connection 是 trait，同名冲突）。
            let timeout_result: io::Result<IrohConnection> = dial_timeout(CONNECT_TIMEOUT, async {
                loop {
                    tokio::select! {
                        res = &mut dial => match res {
                            Ok(conn) => break Ok(conn),
                            Err(e) => {
                                if let Some(incoming) = self.cached_live(to) {
                                    return Ok(incoming.conn);
                                }
                                #[cfg(not(target_arch = "wasm32"))]
                                conn_diag::dial_failed(to, proto.alpn(), &e, self.hints.borrow().contains_key(&to));
                                return Err(io_err(e));
                            }
                        },
                        changed = epoch.changed() => {
                            if changed.is_err() {
                                break dial.await.map_err(io_err);
                            }
                            if let Some(incoming) = self.cached_live(to) {
                                return Ok(incoming.conn);
                            }
                        },
                    }
                }
            })
            .await
            .map_err(|_| io_err("连接超时（15 秒内没有建立）"))?;
            timeout_result?
        } else {
            match dial_timeout(CONNECT_TIMEOUT, self.ep.connect(addr, proto.alpn())).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    conn_diag::dial_failed(to, proto.alpn(), &e, self.hints.borrow().contains_key(&to));
                    return Err(io_err(e));
                }
                Err(_) => return Err(io_err("连接超时（15 秒内没有建立）")),
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        self.track_relay_connection(&conn);
        #[cfg(not(target_arch = "wasm32"))]
        conn_diag::watch(&conn, "out");
        if proto == Proto::Rpc {
            // 双边同时拨号平局裁决（R253）：拨号期间对方连进来的连接已进缓存时，
            // 只有本机出站是胜出方向才取代它；落败时复用已缓存的入站连接，
            // 本机这条只交给 accept 服务、不进缓存。
            #[cfg(not(target_arch = "wasm32"))]
            let cached = self.conns.borrow().get(&to).cloned();
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(cached) = cached.filter(|c| c.conn.close_reason().is_none() && c.conn.stable_id() != conn.stable_id()) {
                let _ = self.own_tx.send(Ready::Own(conn.clone()));
                if should_replace_cached(self.me, to, cached.outbound, true) {
                    self.cache_rpc_connection(to, conn.clone(), true);
                    return Ok(IrohConn { conn, remote: to, scheduling: self.scheduling });
                }
                return Ok(IrohConn { conn: cached.conn, remote: to, scheduling: self.scheduling });
            }
            self.cache_rpc_connection(to, conn.clone(), true);
            let _ = self.own_tx.send(Ready::Own(conn.clone()));
        }
        Ok(IrohConn { conn, remote: to, scheduling: self.scheduling })
    }


}

impl Transport for IrohTransport {
    type Conn = IrohConn;

    fn node_id(&self) -> NodeId {
        self.me
    }

    fn local_hint(&self) -> String {
        encode_hint(&self.current_addr())
    }

    fn add_hint(&self, node: NodeId, hint: &str) {
        // 名册/加入码的地址刷新不能抹掉已经在用的转接自定义路径（R290）。
        let existing_customs: Vec<iroh::TransportAddr> = self
            .hints
            .borrow()
            .get(&node)
            .map(|old| old.addrs.iter().filter(|a| matches!(a, iroh::TransportAddr::Custom(_))).cloned().collect())
            .unwrap_or_default();
        let Some(mut addr) = decode_hint(node, hint) else { return };
        if self.relay_only {
            addr.addrs.retain(|a| a.is_relay() || matches!(a, iroh::TransportAddr::Custom(_)));
        }
        for c in existing_customs {
            addr.addrs.insert(c);
        }
        // R295：接收侧一次过滤 loopback/unspecified relay URL 与虚拟网段 IP
        // （virtual_direct=true 时 virtual_filter 为空，行为不变）。
        filter_hint_addrs(&mut addr, &self.virtual_filter().1, self.allow_loopback_relays, &self.own_relay_urls());
        if node != self.me {
            self.hints.borrow_mut().insert(node, addr);
        }
    }

    async fn connect(&self, to: NodeId, proto: Proto) -> io::Result<IrohConn> {
        if self.offline {
            return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, "NEXUS_TEST_NO_NETWORK：不用网络"));
        }
        if proto != Proto::Rpc {
            return self.dial(to, proto).await;
        }
        // 浏览器节点（wasm32）不做 singleflight：它只经中继、连接数少，
        // 并发拨号的代价是多一条连接，平局裁决与僵尸淘汰仍在；
        // 省下 watch 通知与等待逻辑的体积，守 1.25MB WASM 预算。
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(conn) = self.cached_live(to) {
                return Ok(conn);
            }
            return self.dial(to, proto).await;
        }
        // R253 singleflight：同一 peer 并发 connect 只拨一条，其余等待后复用。
        #[cfg(not(target_arch = "wasm32"))]
        loop {
            if let Some(conn) = self.cached_live(to) {
                return Ok(conn);
            }
            let wait = self.dialing.borrow().get(&to).map(|(gen, tx)| (*gen, tx.subscribe()));
            if let Some((gen, mut rx)) = wait {
                // 拨号最长 CONNECT_TIMEOUT；等待方多等一点，超时说明拨号方
                // 已被取消（条目残留），清掉残留后重新竞争。
                let waited = dial_timeout(CONNECT_TIMEOUT + std::time::Duration::from_secs(5), async {
                    loop {
                        if rx.borrow().is_some() {
                            return;
                        }
                        if rx.changed().await.is_err() {
                            return;
                        }
                    }
                })
                .await;
                if waited.is_err() {
                    let mut dialing = self.dialing.borrow_mut();
                    if dialing.get(&to).is_some_and(|(cur, _)| *cur == gen) {
                        dialing.remove(&to);
                    }
                    continue;
                }
                if let Some(conn) = self.cached_live(to) {
                    return Ok(conn);
                }
                match &*rx.borrow() {
                    // 拨号失败：等待方拿到同一个错误，不再各自重拨形成风暴。
                    Some(Err(e)) => return Err(io_err(e.clone())),
                    // 拨号成功但缓存已被淘汰/关闭，或拨号方被取消：重新竞争。
                    _ => continue,
                }
            }
            let (tx, _rx) = tokio::sync::watch::channel(None);
            let gen = self.next_connection_generation.get() + 1;
            self.next_connection_generation.set(gen);
            self.dialing.borrow_mut().insert(to, (gen, tx.clone()));
            let mut cleanup = DialCleanup { dialing: &self.dialing, to, gen, tx: Some(tx) };
            let result = self.dial(to, proto).await;
            cleanup.finish(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
            return result;
        }
    }

    async fn accept(&self) -> io::Result<(IrohConn, Proto)> {
        // 同一时刻只有一个 accept 在等（运行时让同一个 future 跨循环存活）。
        let mut own = self.own_rx.borrow_mut().take();
        let result = loop {
            let next = async {
                match own.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                // 本机连出去的连接：对方在上面发的请求也要服务。
                Some(ready) = next => match ready {
                    Ready::Own(conn) => {
                        let remote = NodeId(*conn.remote_id().as_bytes());
                        break Ok((IrohConn { conn, remote, scheduling: self.scheduling }, Proto::Rpc));
                    }
                    Ready::Handshake(Ok(conn)) => {
                        if let Some(accepted) = self.admit(conn) {
                            break Ok(accepted);
                        }
                    }
                    Ready::Handshake(Err(_failed)) => {
                        #[cfg(not(target_arch = "wasm32"))]
                        conn_diag::handshake_failed(&_failed);
                    }
                },
                incoming = self.ep.accept() => {
                    let Some(incoming) = incoming else {
                        break Err(io::Error::new(io::ErrorKind::BrokenPipe, "端点已关闭"));
                    };
                    if self.offline {
                        incoming.refuse();
                        continue;
                    }
                    // 握手放到后台：单个连接握手失败或卡住不影响继续接受其他连接。
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let from = conn_diag::IncomingFrom::of(&incoming);
                        let tx = self.own_tx.clone();
                        tokio::spawn(async move {
                            let done = incoming.await.map_err(|e| (from, e.to_string()));
                            let _ = tx.send(Ready::Handshake(done));
                        });
                    }
                    #[cfg(target_arch = "wasm32")]
                    if let Ok(conn) = incoming.await {
                        if let Some(accepted) = self.admit(conn) {
                            break Ok(accepted);
                        }
                    }
                }
            }
        };
        *self.own_rx.borrow_mut() = own;
        result
    }

    fn peer_announced(&self, conn: &IrohConn) {
        // A roster push authenticates the peer, not a process restart. Reuse the
        // newly announced connection for new requests, without closing active
        // streams on the previous connection solely because addresses changed.
        self.cache_rpc_connection(conn.remote, conn.conn.clone(), false);
    }

    fn connection_replaced(&self, peer: NodeId, conn: &IrohConn) -> bool {
        conn.conn.close_reason().is_some()
            && self.conns.borrow().get(&peer).is_some_and(|current| {
                current.conn.stable_id() != conn.conn.stable_id()
                    && current.conn.close_reason().is_none()
            })
    }

    fn evict_connection(&self, peer: NodeId, conn: &IrohConn) -> bool {
        // 只淘汰缓存条目，不 close 连接：在途流继续用它，后续 connect 重新拨号（R253）。
        let evicted = {
            let mut conns = self.conns.borrow_mut();
            if conns.get(&peer).is_some_and(|c| c.conn.stable_id() == conn.conn.stable_id()) {
                conns.remove(&peer);
                true
            } else {
                false
            }
        };
        if evicted {
            self.conn_epoch.send_modify(|v| *v += 1);
        }
        evicted
    }

    fn evict_cached_connection(&self, peer: NodeId) -> bool {
        let evicted = self.conns.borrow_mut().remove(&peer).is_some();
        if evicted {
            self.conn_epoch.send_modify(|v| *v += 1);
        }
        evicted
    }

    fn paths(&self, node: NodeId) -> Vec<nexus_wire::PathInfo> {
        self.managed_paths(node).into_iter().map(|sample| sample.path).collect()
    }

    fn managed_paths(&self, node: NodeId) -> Vec<nexus_fabric::ManagedTransportPath> {
        let Some(CachedRpcConnection { conn, generation, .. }) = self.conns.borrow().get(&node).cloned() else {
            return Vec::new();
        };
        if conn.close_reason().is_some() {
            return Vec::new();
        }
        let list = conn.paths();
        list.iter()
            .map(|p| {
                let stats = p.stats();
                #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
                let mut local = match p.local_addr() {
                    iroh::endpoint::LocalTransportAddr::Ip(Some(ip)) => ip.to_string(),
                    iroh::endpoint::LocalTransportAddr::Ip(None) => "?".to_string(),
                    iroh::endpoint::LocalTransportAddr::Relay(_) => "relay".to_string(),
                    _ => "custom".to_string(),
                };
                let remote = match p.remote_addr() {
                    iroh::TransportAddr::Ip(a) => a.to_string(),
                    iroh::TransportAddr::Relay(u) => u.to_string(),
                    #[cfg(not(target_arch = "wasm32"))]
                    iroh::TransportAddr::Custom(c) if transit::parse_transit_addr(c).is_some() => {
                        // 转接路径（R132/R183）：本端写明是 UDP 还是可靠流，对端写经哪台设备。
                        let (via, _) = transit::parse_transit_addr(c).expect("checked");
                        let udp = c.id() == iroh::NEXUS_UDP_TRANSIT_TRANSPORT_ID;
                        local = if udp { "transit-udp" } else { "transit" }.to_string();
                        format!("via {}", via.short())
                    }
                    other => other.to_string(),
                };
                let metered = local.parse::<std::net::IpAddr>().is_ok_and(|ip| self.metered_ips.borrow().contains(&ip));
                nexus_fabric::ManagedTransportPath {
                    path: nexus_wire::PathInfo {
                        local,
                        remote,
                        kind: if p.is_relay() { PathKind::Relay } else { PathKind::Direct },
                        rtt_us: stats.rtt.as_micros() as u64,
                        tx_bytes: stats.udp_tx.bytes,
                        rx_bytes: stats.udp_rx.bytes,
                        lost_packets: stats.lost_packets,
                        metered,
                    },
                    generation: Some((generation, p.id().to_string())),
                    selected: Some(p.is_selected()),
                }
            })
            .collect()
    }

    fn known_relay_unavailable(&self, node: NodeId) -> bool {
        let hints = self.hints.borrow();
        let Some(addr) = hints.get(&node) else { return false };
        if self.offline || addr.addrs.is_empty() {
            return false;
        }
        let statuses = self.ep.home_relay_status().get();
        addr.addrs.iter().all(|candidate| {
            let iroh::TransportAddr::Relay(url) = candidate else { return false };
            statuses.iter().any(|status| status.url() == url && status.last_error().is_some())
        })
    }

    fn has_interfaces(&self) -> bool {
        cfg!(not(target_arch = "wasm32")) && !self.relay_only
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn interfaces(&self, overrides: &std::collections::BTreeMap<String, bool>) -> Vec<nexus_wire::IfaceInfo> {
        let list = metered::scan();
        let mut ips = std::collections::BTreeSet::new();
        let out = list
            .into_iter()
            .map(|i| {
                let setting = overrides.get(&i.name).copied();
                let metered = setting.unwrap_or(i.auto_metered);
                if metered {
                    ips.extend(i.addrs.iter().copied());
                }
                nexus_wire::IfaceInfo {
                    addrs: i.addrs.iter().map(|a| a.to_string()).collect(),
                    name: i.name,
                    metered,
                    auto_metered: i.auto_metered,
                    setting,
                }
            })
            .collect();
        iroh::nexus_set_metered_ips(ips.iter().copied());
        *self.metered_ips.borrow_mut() = ips;
        out
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn egress_timeout(&self, default: std::time::Duration) -> std::time::Duration {
        let budget = egress_proxy::request_timeout(self.egress_proxy.as_ref(), default);
        if budget > default {
            // Allow the individual proxied request to report its own timeout.
            budget + std::time::Duration::from_secs(2)
        } else {
            default
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn rendezvous_put(&self, seed: [u8; 32], data: Vec<u8>) -> io::Result<()> {
        pool::pool_put(&self.rendezvous, seed, data).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn rendezvous_get(&self, seed: [u8; 32]) -> io::Result<Option<Vec<u8>>> {
        pool::pool_get(&self.rendezvous, seed).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn push_post(&self, endpoint: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> io::Result<u16> {
        discovery::push_post(endpoint, self.ep.tls_config(), headers, body, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_publish_record(
        &self,
        provider_url: &str,
        record: &nexus_core_proto::enrollment::SignedNetworkRendezvousRecord,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<()> {
        discovery::publish_record(provider_url, Some(self.ep.tls_config()), record, auth, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_resolve_record(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
    ) -> io::Result<Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>> {
        discovery::resolve_record(provider_url, Some(self.ep.tls_config()), network_id, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_submit_request(
        &self,
        provider_url: &str,
        request: &nexus_core_proto::enrollment::SignedEnrollmentRequest,
    ) -> io::Result<bool> {
        discovery::submit_request(provider_url, Some(self.ep.tls_config()), request, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_poll_requests(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<Vec<nexus_core_proto::enrollment::SignedEnrollmentRequest>> {
        discovery::poll_requests(provider_url, Some(self.ep.tls_config()), network_id, auth, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_deliver_decision(
        &self,
        provider_url: &str,
        decision: &nexus_core_proto::enrollment::SignedEnrollmentDecision,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<()> {
        discovery::deliver_decision(provider_url, Some(self.ep.tls_config()), decision, auth, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn discovery_poll_decision(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        request_id: nexus_core_proto::enrollment::RequestId,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> io::Result<Option<nexus_core_proto::enrollment::SignedEnrollmentDecision>> {
        discovery::poll_decision(provider_url, Some(self.ep.tls_config()), network_id, request_id, auth, self.egress_proxy.as_ref()).await
    }

    async fn use_relay(&self, url: &str) -> io::Result<()> {
        let url: RelayUrl = url.parse().map_err(|e| io_err(format!("中继地址无效：{e}")))?;
        if self.relay.borrow().contains(&url) {
            return Ok(());
        }
        // 锚点只提供中继，不提供 QUIC 地址发现。锚点与启动参数中继同属优先级 0（R191，
        // 见 sync_health）；同一地址也在连接配置池里时，0 档的那条决定档位。
        self.relay.borrow_mut().push(url.clone());
        self.sync_health();
        #[cfg(not(target_arch = "wasm32"))]
        let active = self.active_pool_urls().contains(&url);
        #[cfg(not(target_arch = "wasm32"))]
        if active {
            self.ep.insert_relay(url.clone(), relay_config_for(&url)).await;
        }
        #[cfg(target_arch = "wasm32")]
        self.ep.insert_relay(url.clone(), std::sync::Arc::new(iroh::RelayConfig::new(url.clone(), None))).await;
        #[cfg(not(target_arch = "wasm32"))]
        self.ep
            .nexus_set_pool_relays(self.active_pool_urls(), self.active_own_urls())
            .await;
        #[cfg(not(target_arch = "wasm32"))]
        self.apply_own_relay_priority();
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn set_relays(&self, relays: &[nexus_fabric::RelayChoice]) -> io::Result<()> {
        // 签名配置里的公共中继地址同样只作后备，不进自有优先集（R182/R291）；
        // 启动参数的公共后备受保护，配置移除同名候选时不连带删掉它。
        let urls: Vec<String> = relays.iter().map(|c| c.url.clone()).collect();
        let (own, config_fallback, _) = classify_pool(&urls, &self.known_public_urls)?;
        let old_active: Vec<RelayUrl> = {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.configured.iter().map(|(u, _)| u.clone()).chain(h.fallback.iter().cloned()).collect()
        };
        // 自有候选带上优先级（R191/R288）：按 (优先级, 规范化 URL) 确定性排序后去重，
        // 同一地址出现多次时保留数值最小（最优先）的那条。
        let mut parsed: Vec<(RelayUrl, u8)> = Vec::new();
        for choice in relays {
            let canonical = canonical_public_relay(&choice.url).unwrap_or_else(|| choice.url.clone());
            let url: RelayUrl = canonical.parse().map_err(|e| io_err(format!("中继地址无效：{e}")))?;
            if own.contains(&url) {
                parsed.push((url, choice.priority));
            }
        }
        parsed.sort_by(|(ua, pa), (ub, pb)| (*pa, ua.as_str()).cmp(&(*pb, ub.as_str())));
        let mut seen: Vec<RelayUrl> = Vec::new();
        parsed.retain(|(url, _)| {
            let fresh = !seen.contains(url);
            if fresh {
                seen.push(url.clone());
            }
            fresh
        });
        let config_fallback_urls: Vec<RelayUrl> = {
            let mut out = Vec::new();
            for url in config_fallback.iter() {
                if !out.contains(url) {
                    out.push(url.clone());
                }
            }
            out
        };
        *self.pool_relays.borrow_mut() = parsed;
        *self.config_fallback_relays.borrow_mut() = config_fallback_urls;
        self.sync_health();
        let new_active: Vec<RelayUrl> = {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.configured.iter().map(|(u, _)| u.clone()).chain(h.fallback.iter().cloned()).collect()
        };
        let inserted: Vec<RelayUrl> = {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.inserted.clone()
        };
        for url in &new_active {
            if !inserted.contains(url) {
                self.ep.insert_relay(url.clone(), relay_config_for(url)).await;
            }
        }
        for url in &inserted {
            if !new_active.contains(url) {
                self.ep.remove_relay(url).await;
            }
        }
        {
            let mut h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            h.inserted = new_active.iter().filter(|u| !h.quarantined.contains_key(*u)).cloned().collect();
        }
        self.ep
            .nexus_set_pool_relays(self.active_pool_urls(), self.active_own_urls())
            .await;
        self.apply_own_relay_priority();
        let _ = old_active;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn relay_runtime(&self) -> Vec<nexus_fabric::RelayRuntime> {
        let pool_statuses = self.ep.nexus_relay_pool_status().get();
        let home_statuses = self.ep.home_relay_status().get();
        let status_for = |url: &RelayUrl| {
            pool_statuses
                .iter()
                .find(|s| s.url() == url)
                .or_else(|| home_statuses.iter().find(|s| s.url() == url))
        };
        let home_selected = |url: &RelayUrl| home_statuses.iter().any(|s| s.url() == url);
        let (configured, fallback, over_limit, quarantined, degraded) = {
            let h = self.health.lock().unwrap_or_else(|e| e.into_inner());
            (
                h.configured.clone(),
                h.fallback.clone(),
                h.over_limit.clone(),
                h.quarantined.keys().cloned().collect::<HashSet<RelayUrl>>(),
                h.degraded_detail.clone(),
            )
        };
        let fixed_set: HashSet<RelayUrl> = self.relay.borrow().iter().cloned().collect();
        let config_priorities: HashMap<RelayUrl, u8> = self.pool_relays.borrow().iter().cloned().collect();
        let mut out: Vec<nexus_fabric::RelayRuntime> = Vec::new();
        for (url, priority) in configured.iter().cloned().chain(fallback.iter().map(|u| (u.clone(), 0))) {
            if out.iter().any(|r| r.url == url.to_string()) {
                continue;
            }
            let status = status_for(&url);
            let is_fallback = fallback.contains(&url);
            let fixed = fixed_set.contains(&url);
            let priority = if fixed { Some(0) } else { config_priorities.get(&url).copied().or(Some(priority)) };
            let last_error = if quarantined.contains(&url) {
                Some("持续失败，已暂时移出候选，正在退避探测".to_string())
            } else if status.is_some_and(|s| s.is_connected()) && degraded.contains_key(&url) {
                degraded.get(&url).cloned()
            } else {
                status.and_then(|s| s.last_error().map(|e| {
                    let mut text = format!("{e:#}");
                    if text.contains("Failed to resolve") || text.contains("Resolve failed") {
                        if let Some(reason) = url.host_str().and_then(egress_guard::last_dns_error_for) {
                            text.push_str(&format!("（{reason}）"));
                        }
                    }
                    text
                }))
            };
            out.push(nexus_fabric::RelayRuntime {
                url: url.to_string(),
                home: home_selected(&url),
                connected: status.is_some_and(|s| s.is_connected()),
                last_error,
                fixed,
                priority,
                fallback: is_fallback,
            });
        }
        for c in over_limit {
            if out.iter().any(|r| r.url == c.url.to_string()) {
                continue;
            }
            let fixed = fixed_set.contains(&c.url);
            let priority = if fixed { Some(0) } else { c.priority };
            out.push(nexus_fabric::RelayRuntime {
                url: c.url.to_string(),
                home: false,
                connected: false,
                last_error: Some("超出每端点 16 条上限未连接".to_string()),
                fixed,
                priority,
                fallback: c.fallback,
            });
        }
        for s in pool_statuses.iter().chain(home_statuses.iter()) {
            if !out.iter().any(|r| r.url == s.url().to_string()) {
                out.push(nexus_fabric::RelayRuntime {
                    url: s.url().to_string(),
                    home: home_selected(s.url()),
                    connected: s.is_connected(),
                    last_error: s.last_error().map(|e| format!("{e:#}")),
                    fixed: false,
                    priority: None,
                    fallback: is_public_relay(s.url()),
                });
            }
        }
        out
    }

    fn public_relay_fallback_enabled(&self) -> bool {
        self.public_relay_fallback_enabled
    }

    fn public_relay_fallback_urls(&self) -> Vec<String> {
        self.known_public_urls.iter().map(|u| u.to_string()).collect()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn member_relay_admission(&self) -> nexus_wire::connectivity::MemberRelayAdmission {
        let (denied, last_denied) = self.admission.denials();
        nexus_wire::connectivity::MemberRelayAdmission { serving: self.admission.serving(), denied, last_denied }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn probe_relay(&self, url: &str, probe_seeds: [[u8; 32]; 2]) -> nexus_fabric::EndpointProbe {
        pool::probe_relay(url, probe_seeds, &load_extra_ca_roots(), self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn set_rendezvous(&self, urls: &[String]) -> io::Result<()> {
        let mut wanted: Vec<String> = self.fixed_rendezvous.clone();
        for u in urls {
            if !wanted.contains(u) {
                wanted.push(u.clone());
            }
        }
        let mut pool = self.rendezvous.borrow_mut();
        let mut additions = Vec::new();
        for url in &wanted {
            if !pool.slots.iter().any(|s| &s.url == url) {
                additions.push(pool::RendezvousSlot {
                    client: rendezvous::Client::new(url, &self.ep)?,
                    url: url.clone(), ok_at: None, error: None,
                });
            }
        }
        if !self.offline {
            self.peer_lookup.set_urls(&self.ep, &wanted)?;
        }
        pool.slots.retain(|s| wanted.contains(&s.url));
        pool.slots.extend(additions);
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn rendezvous_runtime(&self) -> Vec<nexus_fabric::RendezvousRuntime> {
        self.rendezvous.borrow().slots.iter().map(|s| s.runtime()).collect()
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn probe_rendezvous(&self, url: &str, seed: [u8; 32]) -> nexus_fabric::EndpointProbe {
        pool::probe_rendezvous(url, &self.ep, seed, self.egress_proxy.as_ref()).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn set_members(&self, members: &[NodeId]) {
        self.admission.set_members(members);
        self.transit.set_members(members);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn admit_probe(&self, keys: &[NodeId], ttl_ms: u64) {
        self.admission.admit_probe(keys, std::time::Duration::from_millis(ttl_ms));
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn transit_serve(&self, on: bool, limits: nexus_core_proto::connectivity::TransitLimits) {
        self.transit.serve(on, limits);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn transit_authorize(&self, requester: NodeId, target: NodeId, ttl_ms: u64) -> io::Result<()> {
        self.transit.authorize(requester, target, std::time::Duration::from_millis(ttl_ms))?;
        // 转接节点到目标也要有一条转接连接：在后台建立。
        if !self.transit.has_link(target) {
            let id = iroh::EndpointId::from_bytes(&target.0).map_err(io_err)?;
            let mut addr = self.hint_addr(target).unwrap_or_else(|| EndpointAddr::new(id));
            addr.addrs.retain(|a| !matches!(a, iroh::TransportAddr::Custom(_)));
            let ep = self.ep.clone();
            let t = self.transit.clone();
            tokio::spawn(async move {
                if let Ok(conn) = ep.connect(addr, transit::TRANSIT_ALPN).await {
                    t.run_link(conn, target, true).await;
                }
            });
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn transit_sessions(&self) -> Vec<nexus_fabric::TransitRuntime> {
        self.transit.sessions()
    }
    #[cfg(not(target_arch = "wasm32"))]
    fn transit_queued(&self) -> u32 {
        self.transit.queue_status().queued as u32
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn transit_release(&self, target: NodeId) {
        // R296：撤下 hints 里到 target 的转接自定义地址并释放端点 UDP 会话标记；
        // 已选中的其他路径不受影响，后续新连接不再带这条转接候选。
        {
            let mut hints = self.hints.borrow_mut();
            if let Some(addr) = hints.get_mut(&target) {
                addr.addrs.retain(|a| {
                    !matches!(a, iroh::TransportAddr::Custom(c)
                        if transit::parse_transit_addr(c).is_some_and(|(_, peer)| peer == target))
                });
            }
        }
        self.transit.release_peer(target);
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn transit_route(&self, target: NodeId, via: NodeId) -> io::Result<()> {
        if via == target || via == self.me {
            return Err(io_err("转接节点无效"));
        }
        // R183：先登记「本机请求了经 via 到 target 的转接」，转接节点下发的 UDP 会话参数才会被接受。
        self.transit.want_udp(via, target);
        self.ensure_transit_link(via).await?;
        // R183：转接节点开了 UDP 端口时，它在控制连接上下发会话参数，本端登记成功即可走 UDP。稍等一下再定路径，
        // 后就绪的由后台任务补上。
        for _ in 0..30 {
            if self.transit.udp_ready(via, target) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let id = iroh::EndpointId::from_bytes(&target.0).map_err(io_err)?;
        let mut customs = vec![iroh::TransportAddr::Custom(transit::transit_addr(via, target))];
        if self.transit.udp_ready(via, target) {
            customs.push(iroh::TransportAddr::Custom(transit::transit_udp_addr(via, target)));
        }
        {
            let mut hints = self.hints.borrow_mut();
            let addr = hints.entry(target).or_insert_with(|| EndpointAddr::new(id));
            for c in &customs {
                addr.addrs.insert(c.clone());
            }
        }
        // 已有连接（例如经中继的）上立刻加上这条路径（R184 自动转接时连接通常已经在）。
        let addr = EndpointAddr::new(id).with_addrs(customs);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), self.ep.nexus_add_remote_addr(addr)).await;
        Ok(())
    }


    #[cfg(not(target_arch = "wasm32"))]
    fn transit_udp_ready(&self, target: NodeId, via: NodeId) -> bool {
        self.transit.udp_ready(via, target)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn take_events(&self) -> Vec<nexus_fabric::FabricEvent> {
        let mut events = std::mem::take(&mut self.health.lock().unwrap_or_else(|e| e.into_inner()).events);
        events.extend(self.transit.take_events());
        events
    }

    fn peer_rx_bytes(&self, node: NodeId) -> Option<u64> {
        let cached = self.conns.borrow().get(&node).cloned()?;
        if cached.conn.close_reason().is_some() {
            return None;
        }
        let paths = cached.conn.paths();
        let selected = paths.iter().find(|p| p.is_selected())?;
        Some(selected.stats().udp_rx.bytes)
    }

    fn active_peers(&self) -> Vec<(NodeId, &'static str, Option<u32>)> {
        let conns: Vec<(NodeId, IrohConnection)> =
            self.conns.borrow().iter().filter(|(_, c)| c.conn.close_reason().is_none()).map(|(n, c)| (*n, c.conn.clone())).collect();
        conns
            .into_iter()
            .filter_map(|(node, conn)| {
                let paths = conn.paths();
                let selected = paths.iter().find(|p| p.is_selected())?;
                let kind = match selected.remote_addr() {
                    iroh::TransportAddr::Relay(_) => "relay",
                    iroh::TransportAddr::Custom(_) => "transit",
                    _ => "direct",
                };
                Some((node, kind, Some(selected.stats().rtt.as_millis().min(u32::MAX as u128) as u32)))
            })
            .collect()
    }
}

/// R185：BBR 的丢包门限，默认 10%；环境变量 `NEXUS_BBR_LOSS_THRESH`（0.005–0.5）可调。
/// 浏览器里没有环境变量，直接用默认值（也省掉浮点解析进 WebAssembly 的体积）。
pub fn bbr_loss_thresh() -> f64 {
    #[cfg(not(target_arch = "wasm32"))]
    return parse_loss_thresh(std::env::var("NEXUS_BBR_LOSS_THRESH").ok().as_deref());
    #[cfg(target_arch = "wasm32")]
    return DEFAULT_LOSS_THRESH;
}

const DEFAULT_LOSS_THRESH: f64 = 0.10;

#[cfg(not(target_arch = "wasm32"))]
fn parse_loss_thresh(v: Option<&str>) -> f64 {
    v.and_then(|v| v.trim().parse::<f64>().ok()).filter(|x| x.is_finite()).map(|x| x.clamp(0.005, 0.5)).unwrap_or(DEFAULT_LOSS_THRESH)
}

#[cfg(test)]
mod loss_thresh_tests {
    // covers: R185
    #[test]
    fn parse() {
        assert_eq!(super::parse_loss_thresh(None), 0.10);
        assert_eq!(super::parse_loss_thresh(Some("0.02")), 0.02);
        assert_eq!(super::parse_loss_thresh(Some("7")), 0.5);
        assert_eq!(super::parse_loss_thresh(Some("abc")), 0.10);
        assert_eq!(super::parse_loss_thresh(Some("NaN")), 0.10);
    }
}

/// 以 `seed` 为私钥的节点的标识（与 [`IrohTransport::bind`] 得到的一致），不需要先建立端点。
pub fn node_id_from_seed(seed: &[u8; 32]) -> NodeId {
    NodeId(*SecretKey::from_bytes(seed).public().as_bytes())
}

/// 只经中继 `relay` 联系 `node` 的地址提示（浏览器从通行密钥里只知道入口设备和它的中继）。
pub fn relay_hint(node: NodeId, relay: &str) -> Result<String, String> {
    let id = iroh::EndpointId::from_bytes(&node.0).map_err(|e| format!("设备标识无效：{e}"))?;
    let url: RelayUrl = relay.parse().map_err(|e| format!("中继地址无效：{e}"))?;
    Ok(encode_hint(&EndpointAddr::new(id).with_relay_url(url)))
}

/// 地址提示里的中继地址。优先自有/非公共中继（R291 防御纵深）：
/// 旧 hint 可能仍带公共后备，地址集合按序排列时字母序靠前的公共
/// 地区中继（如 aps1）会胜过自有中继，入口拨号便绕道远方。
/// 只有公共中继时才取公共的第一个。
pub fn hint_relay(hint: &str) -> Option<String> {
    let bytes = nexus_wire::hex_decode(hint)?;
    let addrs = decode_addrs(&bytes).or_else(|| postcard::from_bytes::<EndpointAddr>(&bytes).ok().map(|a| a.addrs))?;
    let relays: Vec<&RelayUrl> = addrs
        .iter()
        .filter_map(|a| match a {
            iroh::TransportAddr::Relay(u) => Some(u),
            _ => None,
        })
        .collect();
    relays
        .iter()
        .find(|u| !is_public_relay(u))
        .or_else(|| relays.first())
        .map(|u| u.to_string())
}

/// 地址提示的第一个字节：之后只有地址，不带设备标识（M6.1，标识在提示之外总是已知的）。
const HINT_V2: u8 = 0xa2;

fn encode_hint(addr: &EndpointAddr) -> String {
    let mut bytes = vec![HINT_V2];
    bytes.extend(postcard::to_allocvec(&addr.addrs).expect("地址总能编码"));
    nexus_wire::hex_encode(&bytes)
}

fn decode_addrs(bytes: &[u8]) -> Option<std::collections::BTreeSet<iroh::TransportAddr>> {
    let rest = bytes.strip_prefix(&[HINT_V2])?;
    match postcard::take_from_bytes(rest) {
        Ok((addrs, [])) => Some(addrs),
        _ => None,
    }
}

fn decode_hint(node: NodeId, hint: &str) -> Option<EndpointAddr> {
    let id = iroh::EndpointId::from_bytes(&node.0).ok()?;
    let bytes = nexus_wire::hex_decode(hint)?;
    if let Some(addrs) = decode_addrs(&bytes) {
        let mut addr = EndpointAddr::new(id);
        addr.addrs = addrs;
        return Some(addr);
    }
    // 旧的提示（数据目录里存着的）：完整的端点地址，标识必须对得上。
    postcard::from_bytes::<EndpointAddr>(&bytes).ok().filter(|a| a.id == id)
}

pub struct IrohConn {
    conn: IrohConnection,
    remote: NodeId,
    scheduling: bool,
}

impl IrohConn {
    /// 本端视角的连接标识：同一条连接多次取到时相同，不同连接不同。
    pub fn stable_id(&self) -> usize {
        self.conn.stable_id()
    }
}

impl Connection for IrohConn {
    type Stream = Join<RecvStream, SendStream>;

    fn remote(&self) -> NodeId {
        self.remote
    }

    fn path_kind(&self) -> Option<PathKind> {
        let paths = self.conn.paths();
        let selected = paths.iter().find(|p| p.is_selected())?;
        Some(if selected.is_relay() { PathKind::Relay } else { PathKind::Direct })
    }

    fn selected_path(&self) -> (Option<PathKind>, Option<String>) {
        let paths = self.conn.paths();
        let Some(selected) = paths.iter().find(|p| p.is_selected()) else {
            return (None, None);
        };
        let kind = if selected.is_relay() {
            Some(PathKind::Relay)
        } else if selected.is_ip() {
            Some(PathKind::Direct)
        } else {
            None
        };
        (kind, Some(selected.id().to_string()))
    }

    fn trace_exec_connection(&self, direction: &'static str) {
        #[cfg(not(target_arch = "wasm32"))]
        if std::env::var_os("NEXUS_R57_DIAG").is_some() {
            let paths: Vec<_> = self.conn.paths().iter().take(16).map(|p| {
                let stats = p.stats();
                nexus_fabric::diag::json!({
                    "id": p.id().to_string(),
                    "local": format!("{:?}", p.local_addr()),
                    "remote": p.remote_addr().to_string(),
                    "selected": p.is_selected(),
                    "rtt_us": stats.rtt.as_micros() as u64,
                    "rx_bytes": stats.udp_rx.bytes,
                    "tx_bytes": stats.udp_tx.bytes,
                })
            }).collect();
            nexus_fabric::diag::emit("r57.exec_connection", nexus_fabric::diag::json!({
                "conn": self.conn.stable_id(), "direction": direction, "paths": paths,
            }));
        }
        #[cfg(target_arch = "wasm32")]
        let _ = direction;
    }

    async fn open_bi(&self) -> io::Result<Self::Stream> {
        let (send, recv) = self.conn.open_bi().await.map_err(io_err)?;
        Ok(tokio::io::join(recv, send))
    }

    fn set_priority(&self, stream: &mut Self::Stream, priority: i32) {
        if self.scheduling {
            let _ = stream.writer().set_priority(priority);
        }
    }

    async fn accept_bi(&self) -> io::Result<Option<Self::Stream>> {
        match self.conn.accept_bi().await {
            Ok((send, recv)) => Ok(Some(tokio::io::join(recv, send))),
            Err(_) => Ok(None),
        }
    }
}

/// 额外信任的根证书：`SSL_CERT_FILE` 指的文件，没有就用系统的证书包。
///
/// iroh 默认只信任编译进去的 Mozilla 根证书，企业代理、沙箱里的出站代理会用自己的根证书重新签发
/// 中继和地址发现服务的证书，不加这些就连不上中继。它们只用来验证这些外部服务的 TLS 证书，
/// 设备之间的连接仍靠设备密钥认证。
#[cfg(not(target_arch = "wasm32"))]
fn load_extra_ca_roots() -> Vec<rustls_pki_types::CertificateDer<'static>> {
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty()) {
        paths.push(std::path::PathBuf::from(path));
    }
    for fallback in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"] {
        let path = std::path::PathBuf::from(fallback);
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .map(|pem| parse_pem_certs(&pem))
        .find(|certs| !certs.is_empty())
        .unwrap_or_default()
}

/// PEM 里的所有证书；坏掉的条目跳过，不让一张坏证书拖累整个证书包。
#[cfg(not(target_arch = "wasm32"))]
fn parse_pem_certs(pem: &[u8]) -> Vec<rustls_pki_types::CertificateDer<'static>> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::pem_slice_iter(pem).filter_map(Result::ok).collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn relay_only_uses_relaxed_path_keepalive_defaults() {
        assert_eq!(
            default_path_timeouts(true),
            (std::time::Duration::from_secs(1), std::time::Duration::from_secs(5))
        );
        assert_eq!(
            default_path_timeouts(false),
            (std::time::Duration::from_secs(3), std::time::Duration::from_secs(15))
        );
    }
    use super::*;

    // 两张证书（内容不必是真的证书，PEM 解析只管 base64），中间夹着别的 PEM 块和注释。
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn parse_pem_certs_reads_every_certificate() {
        let pem = b"# bundle\n-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n\
-----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\nAwQF\nBgc=\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certs(pem);
        assert_eq!(certs.iter().map(|c| c.as_ref().to_vec()).collect::<Vec<_>>(), vec![vec![0, 1, 2], vec![3, 4, 5, 6, 7]]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn parse_pem_certs_without_certificates_is_empty() {
        assert!(parse_pem_certs(b"not a pem file").is_empty());
    }

    #[test]
    fn relay_hints_round_trip() {
        let node = NodeId(*SecretKey::from_bytes(&[3; 32]).public().as_bytes());
        let hint = relay_hint(node, "https://bewith.link").unwrap();
        assert_eq!(hint_relay(&hint).as_deref(), Some("https://bewith.link/"));
        assert!(relay_hint(node, "not a url").is_err());
        assert_eq!(hint_relay("zz"), None);
        assert_eq!(node_id_from_seed(&[3; 32]), node);
    }

    /// 地址提示不带设备标识（M6.1）；数据目录里存着的旧提示照样能用；标识对不上的旧提示不用。
    #[test]
    fn hints_omit_the_node_id() {
        let node = NodeId(*SecretKey::from_bytes(&[3; 32]).public().as_bytes());
        let id = iroh::EndpointId::from_bytes(&node.0).unwrap();
        let addr = EndpointAddr::new(id)
            .with_relay_url("https://bewith.link".parse().unwrap())
            .with_ip_addr("192.0.2.7:4433".parse().unwrap());
        let hint = encode_hint(&addr);
        let legacy = nexus_wire::hex_encode(&postcard::to_allocvec(&addr).unwrap());
        assert!(hint.len() + 2 * 31 <= legacy.len(), "{} 对 {}", hint.len(), legacy.len());
        assert_eq!(decode_hint(node, &hint), Some(addr.clone()));
        assert_eq!(decode_hint(node, &legacy), Some(addr));
        let other = NodeId(*SecretKey::from_bytes(&[4; 32]).public().as_bytes());
        assert_eq!(decode_hint(other, &legacy), None);
        assert_eq!(hint_relay(&legacy).as_deref(), Some("https://bewith.link/"));
    }

    // covers: R189
    #[test]
    fn strip_virtual_addrs_keeps_physical_and_relay() {
        let node = NodeId(*SecretKey::from_bytes(&[5; 32]).public().as_bytes());
        let id = iroh::EndpointId::from_bytes(&node.0).unwrap();
        let mut addr = EndpointAddr::new(id)
            .with_relay_url("https://signal.bewith.link".parse().unwrap())
            .with_ip_addr("10.144.144.11:4433".parse().unwrap())
            .with_ip_addr("192.168.1.20:4433".parse().unwrap());
        let nets = vec![("10.144.144.133".parse().unwrap(), 24u8)];
        strip_virtual_addrs(&mut addr, &nets);
        let ips: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
        assert_eq!(ips, vec!["192.168.1.20:4433".to_string()]);
        assert!(addr.addrs.iter().any(|a| a.is_relay()));
        // 开关打开时 virtual_filter 为空，strip 不动任何地址。
        let mut addr2 = EndpointAddr::new(id).with_ip_addr("10.144.144.11:4433".parse().unwrap());
        strip_virtual_addrs(&mut addr2, &[]);
        assert_eq!(addr2.ip_addrs().count(), 1);
    }

    // covers: R127
    #[test]
    fn public_relay_urls_match_default_map() {
        let from_map: std::collections::BTreeSet<String> =
            iroh::defaults::prod::default_relay_map().urls::<Vec<_>>().iter().map(|u| u.to_string()).collect();
        let listed: std::collections::BTreeSet<String> = public_relay_urls().into_iter().collect();
        assert_eq!(listed, from_map, "展开清单与 iroh 默认中继表必须是同一份真相");
    }

    // covers: R127
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn classify_pool_separates_public_fallback_from_own() {
        let urls = vec![
            "https://signal.example".to_string(),
            "https://use1-1.relay.n0.iroh.link".to_string(),
            "https://use1-1.relay.n0.iroh.link./".to_string(),
            "https://relay-b.example".to_string(),
        ];
        let (own, fallback, configs) = classify_pool(&urls, &[]).unwrap();
        assert_eq!(own.len(), 2, "自建两个：{own:?}");
        assert_eq!(fallback.len(), 1, "公共后备一个（等价形式去重）：{fallback:?}");
        assert!(is_public_relay(&fallback[0]));
        assert_eq!(configs.len(), 3);
        let public_config = configs.iter().find(|c| c.url == fallback[0]).unwrap();
        assert!(public_config.quic.is_some(), "公共后备保留 QUIC 探测配置");
        assert!(configs.iter().filter(|c| c.url != fallback[0]).all(|c| c.quic.is_none()));
    }

    // covers: R253
    #[test]
    fn simultaneous_dial_tie_break_is_deterministic() {
        let small = NodeId([1; 32]);
        let large = NodeId([2; 32]);
        // 较小方的出站胜出：两边对同一条连接的保留结论一致。
        assert!(outbound_preferred(small, large));
        assert!(!outbound_preferred(large, small));
        // 小方：已缓存入站（大方拨来的）应被自己的出站取代；已缓存出站不被入站取代。
        assert!(should_replace_cached(small, large, false, true));
        assert!(!should_replace_cached(small, large, true, false));
        // 大方：已缓存出站应被小方拨来的入站取代；已缓存入站不被自己的出站取代。
        assert!(should_replace_cached(large, small, true, false));
        assert!(!should_replace_cached(large, small, false, true));
        // 同方向先到先得，不无谓切换。
        assert!(!should_replace_cached(small, large, true, true));
        assert!(!should_replace_cached(large, small, false, false));
    }

    // covers: R295 F295-1, F295-2
    #[test]
    fn r295_filter_hint_strips_loopback_relay_and_virtual_net_reusing_existing_checks() {
        let node = NodeId(*SecretKey::from_bytes(&[11; 32]).public().as_bytes());
        let id = iroh::EndpointId::from_bytes(&node.0).unwrap();
        let mut addr = EndpointAddr::new(id)
            .with_relay_url("http://127.0.0.1:3341".parse().unwrap())
            .with_relay_url("https://signal.bewith.link".parse().unwrap())
            .with_ip_addr("10.144.144.11:4433".parse().unwrap())
            .with_ip_addr("192.168.1.20:4433".parse().unwrap());
        let nets = vec![("10.144.144.0".parse().unwrap(), 24u8)];
        filter_hint_addrs(&mut addr, &nets, false, &[]);
        let relays: Vec<String> = addr.addrs.iter().filter_map(|a| match a {
            iroh::TransportAddr::Relay(u) => Some(u.to_string()),
            _ => None,
        }).collect();
        assert_eq!(relays, vec!["https://signal.bewith.link/".to_string()], "loopback relay 必须被剥离");
        let ips: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
        assert_eq!(ips, vec!["192.168.1.20:4433".to_string()], "虚拟网段 IP 必须被剥离");

        // 与本机自己配置的中继相同的 loopback 中继保留（浏览器经
        // anchor-dev localhost 中继登记的入口），别的 loopback 仍剥离。
        let mut addr_keep = EndpointAddr::new(id)
            .with_relay_url("http://127.0.0.1:3341".parse().unwrap())
            .with_relay_url("http://localhost:9999".parse().unwrap());
        let keep: Vec<RelayUrl> = vec!["http://127.0.0.1:3341".parse().unwrap()];
        filter_hint_addrs(&mut addr_keep, &nets, false, &keep);
        let kept: Vec<String> = addr_keep.addrs.iter().filter_map(|a| match a {
            iroh::TransportAddr::Relay(u) => Some(u.to_string()),
            _ => None,
        }).collect();
        assert_eq!(kept, vec!["http://127.0.0.1:3341/".to_string()]);

        // 显式 local-only（allow_loopback=true）保留 loopback relay，但 virtual_direct=false 仍剥离虚拟 IP。
        let mut addr2 = EndpointAddr::new(id)
            .with_relay_url("http://127.0.0.1:3341".parse().unwrap())
            .with_ip_addr("10.144.144.11:4433".parse().unwrap());
        filter_hint_addrs(&mut addr2, &nets, true, &[]);
        assert!(addr2.addrs.iter().any(|a| matches!(a, iroh::TransportAddr::Relay(u) if u.as_str().contains("127.0.0.1"))));
        assert_eq!(addr2.ip_addrs().count(), 0);

        // virtual_direct=true 回归：nets 为空时虚拟网段 IP 原样保留。
        let mut addr3 = EndpointAddr::new(id)
            .with_relay_url("http://127.0.0.1:3341".parse().unwrap())
            .with_ip_addr("10.144.144.11:4433".parse().unwrap());
        filter_hint_addrs(&mut addr3, &[], false, &[]);
        assert_eq!(addr3.ip_addrs().count(), 1);
        assert!(!addr3.addrs.iter().any(|a| matches!(a, iroh::TransportAddr::Relay(_))));
    }

    // covers: R295 F295-1
    #[tokio::test(flavor = "current_thread")]
    async fn r295_current_addr_hides_loopback_relay_unless_explicit_local_only() {
        let config = |allow_loopback_relays| Config {
            relay: Relay::Pool(vec!["http://127.0.0.1:3341".to_string()]),
            discovery: false,
            bind: Some(([127, 0, 0, 1], 0).into()),
            direct: true,
            scheduling: true,
            rendezvous: None,
            allow_virtual_direct: false,
            keepalive: None,
            public_relay_fallback: false,
            public_relay_urls: None,
            allow_loopback_relays,
            egress_proxy: EgressProxy::Off,
        };
        let t = IrohTransport::bind([12; 32], config(false)).await.unwrap();
        let hint = t.local_hint();
        let decoded = decode_hint(t.node_id(), &hint).unwrap();
        assert!(!decoded.addrs.iter().any(|a| matches!(a, iroh::TransportAddr::Relay(u) if nexus_fabric::relay_url_is_loopback(u.as_str()))),
            "通告侧 local_hint/current_addr 不得含 loopback relay");
        // local-only 显式开关保留 loopback relay（本机开发/测试）。
        let t2 = IrohTransport::bind([13; 32], config(true)).await.unwrap();
        let decoded2 = decode_hint(t2.node_id(), &t2.local_hint()).unwrap();
        assert!(decoded2.addrs.iter().any(|a| matches!(a, iroh::TransportAddr::Relay(u) if u.as_str().contains("127.0.0.1"))));
    }

    // covers: R291
    #[test]
    fn hint_relay_prefers_own_over_public_fallback() {
        // 旧 hint 同时带自有与公共后备：集合序里 aps1 公共中继排在
        // signal 自有中继前面，hint_relay 仍必须取自有的。
        let node = NodeId(*SecretKey::from_bytes(&[21; 32]).public().as_bytes());
        let id = iroh::EndpointId::from_bytes(&node.0).unwrap();
        let addr = EndpointAddr::new(id)
            .with_relay_url("https://aps1-1.relay.n0.iroh.link".parse().unwrap())
            .with_relay_url("https://signal.bewith.link".parse().unwrap())
            .with_relay_url("https://use1-1.relay.n0.iroh.link".parse().unwrap());
        assert_eq!(
            hint_relay(&encode_hint(&addr)).as_deref(),
            Some("https://signal.bewith.link/")
        );
        // 只有公共中继时取公共的（纯公共节点入口仍可用）。
        let public_only = EndpointAddr::new(id)
            .with_relay_url("https://use1-1.relay.n0.iroh.link".parse().unwrap())
            .with_relay_url("https://aps1-1.relay.n0.iroh.link".parse().unwrap());
        let picked = hint_relay(&encode_hint(&public_only)).unwrap();
        assert!(canonical_public_relay(&picked).is_some(), "{picked}");
    }

    // covers: R291
    #[test]
    fn advertised_relays_exclude_public_fallback_unless_no_own() {
        let own: Vec<RelayUrl> = vec!["https://signal.bewith.link".parse().unwrap()];
        let fallback: Vec<RelayUrl> = public_relay_urls()
            .iter()
            .map(|u| u.parse().unwrap())
            .collect();
        assert_eq!(select_advertised_relays(&own, &fallback, Some(&fallback[0])), own);
        // 无自有：只通告单个后备，优先当前 home。
        assert_eq!(
            select_advertised_relays(&[], &fallback, Some(&fallback[2])),
            vec![fallback[2].clone()]
        );
        assert_eq!(
            select_advertised_relays(&[], &fallback, None),
            vec![fallback[0].clone()]
        );
        assert!(select_advertised_relays(&[], &[], None).is_empty());
    }

    // covers: R291
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn supplement_fallback_only_when_all_hint_relays_failed() {
        let own: RelayUrl = "https://signal.bewith.link".parse().unwrap();
        let other: RelayUrl = "https://relay-b.example".parse().unwrap();
        assert!(!should_supplement_fallback(&[], std::slice::from_ref(&own)));
        assert!(!should_supplement_fallback(std::slice::from_ref(&own), &[]));
        assert!(!should_supplement_fallback(
            &[own.clone(), other.clone()],
            std::slice::from_ref(&own)
        ));
        assert!(should_supplement_fallback(
            &[own.clone(), other.clone()],
            &[own, other]
        ));
    }

    // covers: R291
    #[tokio::test(flavor = "current_thread")]
    async fn current_addr_hint_excludes_public_fallback() {
        let config = |relay: Relay| Config {
            relay,
            discovery: false,
            bind: Some(([127, 0, 0, 1], 0).into()),
            direct: true,
            scheduling: true,
            rendezvous: None,
            allow_virtual_direct: false,
            keepalive: None,
            public_relay_fallback: true,
            public_relay_urls: Some(vec![
                "http://127.0.0.1:3343".to_string(),
                "http://127.0.0.1:3344".to_string(),
            ]),
            allow_loopback_relays: true,
            egress_proxy: EgressProxy::Off,
        };
        let relays_of = |t: &IrohTransport| -> Vec<String> {
            decode_hint(t.node_id(), &t.local_hint())
                .unwrap()
                .addrs
                .iter()
                .filter_map(|a| match a {
                    iroh::TransportAddr::Relay(u) => Some(u.to_string()),
                    _ => None,
                })
                .collect()
        };
        // 有自有中继：hint 只带自有，注入的公共后备一个都不通告。
        let t = IrohTransport::bind(
            [22; 32],
            config(Relay::Pool(vec!["http://127.0.0.1:3341".to_string()])),
        )
        .await
        .unwrap();
        assert_eq!(relays_of(&t), vec!["http://127.0.0.1:3341/".to_string()]);
        // 无自有中继：hint 只带单个后备，不把整个后备池写进去。
        let t2 = IrohTransport::bind([23; 32], config(Relay::Pool(vec![])))
            .await
            .unwrap();
        assert_eq!(relays_of(&t2).len(), 1, "{:?}", relays_of(&t2));
    }

}
