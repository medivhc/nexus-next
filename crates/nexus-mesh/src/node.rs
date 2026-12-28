//! 可运行多线程 `MeshDaemon`：整合 Noise_IKpsk2、多传输/443 中继迁移、实时丢包自适应 RS-FEC、
//! 零信任 OSPF 多跳路由与真实 OS L3 TUN 网卡转发（Phase 1 M1.4 闭环，R401–R405）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use nexus_mesh_core::fec::AdaptiveFecPolicy;
use nexus_mesh_core::frame::{
    FrameHeader, FrameType, HopHeader, FLAG_REDUNDANT_DUP, HEADER_LEN, WIRE_VERSION,
};
use nexus_mesh_core::ipam::{NodeAddress, VirtualIpAllocator};
use nexus_mesh_core::noise::{
    initiate_handshake, respond_handshake, HandshakeInit, HandshakePolicy, HandshakeResp,
    InitiatorState, MembershipProof, MeshSession, StaticKeypair,
};
use nexus_mesh_core::ospf::{
    Ipv4Cidr, LinkStateAdvertisement, LinkStateDb, NeighborLink, RoutingTable, SubnetAnnouncement,
    SubnetRouteDecision,
};
use nexus_mesh_core::types::{HardwareCaps, NetworkId, NodeId, NodeRole, NodeShortId, SessionId};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex, RwLock};

use crate::control::{
    check_lsa_seq_safe, sign_lsa, verify_lsa_signature, ControlEnvelope, LsaSeqStore,
};
use crate::engine::now_ms;
use crate::fec_wire::{FecWireReceiver, FecWireSender};
use crate::l3::{check_subnet_acl_fail_closed, parse_l3_packet, L3PacketMeta, DEFAULT_HOP_TTL};
use crate::relay::{decode_relay_packet, encode_forward, encode_signed_register_now, RelayPacket};
use crate::tun_device::L3TunInterface;
use crate::udp::bind_udp_socket;

const MAGIC_HS_INIT: [u8; 4] = *b"NHI1";
const MAGIC_HS_RESP: [u8; 4] = *b"NHR1";
const PING_KIND: u8 = 0x50;
const PONG_KIND: u8 = 0x51;

/// FEC 模式配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FecMode {
    /// 按跳实时丢包自动启停（>3% 开启，归零 10s 关闭）。
    Auto,
    /// 关闭 RS-FEC。
    Off,
    /// 强制按高丢包档位（15% -> k=10, m=4）启用，便于压测对照。
    ForceHigh,
}

/// 静态对端配置（引导直连地址或经 443 中继可达）。
#[derive(Debug, Clone)]
pub struct PeerBootstrap {
    pub name: String,
    pub node_id: NodeId,
    pub x25519_public: [u8; 32],
    pub direct_addr: Option<SocketAddr>,
}

/// `MeshDaemon` 启动配置。
#[derive(Clone)]
pub struct MeshDaemonConfig {
    pub node_name: String,
    pub node_seed: [u8; 32],
    pub root_seed: [u8; 32],
    pub network_id: NetworkId,
    pub role: NodeRole,
    pub public_backbone: bool,
    pub listen_udp: SocketAddr,
    pub relay_udp: Option<SocketAddr>,
    /// 可选 WSS(443) 盲转中继地址：当 UDP 被企业防火墙封锁时自动建立加密长连承载握手与 L3 转发。
    pub relay_wss: Option<SocketAddr>,
    pub peers: Vec<PeerBootstrap>,
    pub all_member_ids: Vec<NodeId>,
    pub proxy_subnets: Vec<Ipv4Cidr>,
    pub fec_mode: FecMode,
    pub status_file: Option<PathBuf>,
}

/// 节点运行状态 JSON 快照（供自动化 E2E 与对比基准读取）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    pub node_name: String,
    pub virtual_ipv4: String,
    pub virtual_ipv6: String,
    pub role: String,
    pub listen_udp: String,
    pub established_peers: Vec<String>,
    pub route_count: usize,
    pub ospf_convergence_ms: Option<u64>,
    pub tx_l3_packets: u64,
    pub rx_l3_packets: u64,
    pub forwarded_hops: u64,
    pub fec_recovered_packets: u64,
    #[serde(default)]
    pub rejected_endpoint_announcements: u64,
}

#[derive(Default)]
struct DaemonMetrics {
    tx_l3: AtomicU64,
    rx_l3: AtomicU64,
    forwarded_hops: AtomicU64,
    fec_recovered: AtomicU64,
    rejected_endpoint_announcements: AtomicU64,
    ospf_converged_ms: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivePath {
    Direct(SocketAddr),
    Relay,
}

const INTRODUCED_ENDPOINT_TTL: Duration = Duration::from_secs(3);
const INTRODUCED_PROBE_INTERVAL: Duration = Duration::from_millis(250);
const INTRODUCED_SENDER_BUDGET: u32 = 16;
const INTRODUCED_GLOBAL_BUDGET: u32 = 64;

#[derive(Clone, Copy)]
struct IntroducedEndpoint {
    addr: SocketAddr,
    introducer: NodeId,
    expires_at: Instant,
}

#[derive(Default)]
struct IntroducedEndpointState {
    candidate: Option<IntroducedEndpoint>,
    last_attempt: Option<Instant>,
}

impl IntroducedEndpointState {
    fn live(&self, now: Instant) -> Option<IntroducedEndpoint> {
        self.candidate
            .filter(|candidate| now < candidate.expires_at)
    }

    fn offer(&mut self, addr: SocketAddr, introducer: NodeId, now: Instant) {
        // A repeat or different endpoint cannot overwrite a live candidate
        // or restart its TTL. Authenticated new offers can replace it only
        // after expiry; the per-target attempt budget survives replacement.
        if self.live(now).is_none() {
            self.candidate = Some(IntroducedEndpoint {
                addr,
                introducer,
                expires_at: now + INTRODUCED_ENDPOINT_TTL,
            });
        }
    }

    fn claim(&mut self, now: Instant) -> Option<IntroducedEndpoint> {
        let candidate = self.live(now)?;
        if self
            .last_attempt
            .is_some_and(|last| now.saturating_duration_since(last) < INTRODUCED_PROBE_INTERVAL)
        {
            return None;
        }
        self.last_attempt = Some(now);
        Some(candidate)
    }

    fn clear(&mut self) {
        self.candidate = None;
        // Do not reset the rate budget on a direct response or expiry.
    }
}

#[derive(Default)]
struct ProbeWindow {
    start: Option<Instant>,
    count: u32,
}

impl ProbeWindow {
    fn refresh(&mut self, now: Instant) {
        if self
            .start
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1))
        {
            self.start = Some(now);
            self.count = 0;
        }
    }
}

#[derive(Default)]
struct IntroducedProbeBudget {
    global: ProbeWindow,
    by_sender: BTreeMap<NodeId, ProbeWindow>,
}

impl IntroducedProbeBudget {
    fn claim(&mut self, sender: NodeId, now: Instant) -> bool {
        self.global.refresh(now);
        let window = self.by_sender.entry(sender).or_default();
        window.refresh(now);
        if self.global.count >= INTRODUCED_GLOBAL_BUDGET || window.count >= INTRODUCED_SENDER_BUDGET
        {
            return false;
        }
        self.global.count += 1;
        window.count += 1;
        true
    }
}

struct PeerRuntime {
    bootstrap: PeerBootstrap,
    session: Option<MeshSession>,
    pending_init: Option<(InitiatorState, HandshakeInit)>,
    direct_addr: Option<SocketAddr>,
    active_path: Option<ActivePath>,
    last_direct_rx_ms: u64,
    verified_direct_rx: Option<(SocketAddr, Instant)>,
    introduced_endpoint: IntroducedEndpointState,
    last_any_rx_ms: u64,
    last_link_up: bool,
    rtt_ms: f32,
    loss_rate: f32,
    remote_loss_rate: f32,
    rx_expected_counter: Option<u64>,
    rx_received_window: u32,
    rx_lost_window: u32,
    fec_sender: FecWireSender,
    fec_receiver: FecWireReceiver,
}

impl PeerRuntime {
    fn new(bootstrap: PeerBootstrap, fec_mode: FecMode) -> Self {
        let mut fec_sender = FecWireSender::new();
        if fec_mode == FecMode::ForceHigh {
            fec_sender.update_loss(0.15, 0);
        }
        let direct_addr = bootstrap.direct_addr;
        let active_path = direct_addr.map(ActivePath::Direct);
        Self {
            bootstrap,
            session: None,
            pending_init: None,
            direct_addr,
            active_path,
            last_direct_rx_ms: 0,
            verified_direct_rx: None,
            introduced_endpoint: IntroducedEndpointState::default(),
            last_any_rx_ms: 0,
            last_link_up: true,
            rtt_ms: 20.0,
            loss_rate: 0.0,
            remote_loss_rate: 0.0,
            rx_expected_counter: None,
            rx_received_window: 0,
            rx_lost_window: 0,
            fec_sender,
            fec_receiver: FecWireReceiver::new(),
        }
    }

    fn effective_tx_loss(&self) -> f32 {
        self.remote_loss_rate.max(self.loss_rate)
    }

    fn note_rx_counter(&mut self, counter: u64, fec_mode: FecMode, now: u64) {
        if let Some(exp) = self.rx_expected_counter {
            if counter > exp {
                let gap = (counter - exp).min(64) as u32;
                self.rx_lost_window = self.rx_lost_window.saturating_add(gap);
            }
            if counter >= exp {
                self.rx_expected_counter = Some(counter + 1);
            }
        } else {
            self.rx_expected_counter = Some(counter + 1);
        }
        self.rx_received_window = self.rx_received_window.saturating_add(1);
        if self.rx_received_window + self.rx_lost_window >= 12 {
            let total = (self.rx_received_window + self.rx_lost_window) as f32;
            let sample = (self.rx_lost_window as f32) / total;
            self.loss_rate = self.loss_rate * 0.4 + sample * 0.6;
            self.rx_received_window = 0;
            self.rx_lost_window = 0;
            if fec_mode == FecMode::Auto {
                let eff = self.effective_tx_loss();
                self.fec_sender.update_loss(eff, now);
            }
        }
    }
}

struct SharedState {
    cfg: MeshDaemonConfig,
    trusted_endpoint_introducers: BTreeSet<NodeId>,
    introduced_probe_budget: Mutex<IntroducedProbeBudget>,
    policy: HandshakePolicy,
    keypair: StaticKeypair,
    local_proof: MembershipProof,
    local_addr: NodeAddress,
    udp_socket: Arc<UdpSocket>,
    tun: Arc<L3TunInterface>,
    peers: RwLock<HashMap<NodeId, Arc<Mutex<PeerRuntime>>>>,
    session_to_peer: RwLock<HashMap<SessionId, NodeId>>,
    short_to_node: RwLock<HashMap<NodeShortId, NodeId>>,
    ipam: Arc<VirtualIpAllocator>,
    lsdb: RwLock<LinkStateDb>,
    last_lsa_seq: RwLock<HashMap<NodeId, u64>>,
    routing: RwLock<Arc<RoutingTable>>,
    lsa_seq: AtomicU64,
    lsa_seq_store: Option<LsaSeqStore>,
    started_at_ms: u64,
    expected_routes: usize,
    relay_wss_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    metrics: DaemonMetrics,
}

/// 正在运行的完整 Phase 1 L3 组网守护进程句柄。
pub struct MeshDaemon {
    shared: Arc<SharedState>,
    listen_addr: SocketAddr,
    shutdown_tx: Option<watch::Sender<bool>>,
}

/// 默认 WSS 443 回退中继 TLS SNI 与路径（未显式覆盖时使用）。
pub const DEFAULT_RELAY_WSS_SNI: &str = "nexus.relay";
pub const DEFAULT_RELAY_WSS_PATH: &str = "/mesh-v2";

/// 预签发的真实成员鉴权材料（供非 Admin 的普通 Member 节点接入 Mesh v2，绝不持有 `root_seed`）。
#[derive(Debug, Clone)]
pub struct PreIssuedMeshAuth {
    /// 网络根公钥（来自已验签的 `SignedRoster::root`）。
    pub root_pub: [u8; 32],
    /// 由持有根私钥的 Admin 节点签发给本机的 `MembershipProof`。
    pub local_proof: MembershipProof,
    /// 使用标准 RFC 7748 Ed25519→X25519 派生，使所有节点仅凭名册公钥即可完成静态 DH。
    pub use_rfc7748_x25519: bool,
}

impl MeshDaemon {
    /// 从 `status_file` 同目录派生 LSA 序号持久化文件路径（issue #385）。
    fn lsa_seq_store_path(cfg: &MeshDaemonConfig) -> Option<std::path::PathBuf> {
        cfg.status_file
            .as_ref()
            .map(|sf| sf.with_extension("lsaseq.json"))
    }

    fn open_lsa_seq_store(cfg: &MeshDaemonConfig) -> Option<LsaSeqStore> {
        Self::lsa_seq_store_path(cfg).map(LsaSeqStore::new)
    }

    /// 冷启动恢复本机 LSA 序号：持久化值 + `LSA_SEQ_RESTART_STEP` 小步进（issue #385）。
    /// 避免重启后 seq 从 1 重来而被全网 `check_lsa_seq_safe` 拒绝导致长时间不可达。
    fn restore_lsa_seq(cfg: &MeshDaemonConfig) -> u64 {
        Self::open_lsa_seq_store(cfg).map_or(0, |store| store.restore())
    }

    /// 启动守护进程（绑定真实 UDP 套接字、注册中继、拉起握手/心跳/OSPF/TUN 四条异步管线）。
    pub async fn start(cfg: MeshDaemonConfig, tun: L3TunInterface) -> io::Result<Self> {
        Self::start_with_wss_options(cfg, tun, None, None).await
    }

    /// 启动守护进程并可选覆写 WSS 443 中继的 TLS SNI 与 HTTP Upgrade 路径（R401 / F401-3）。
    pub async fn start_with_wss_options(
        cfg: MeshDaemonConfig,
        tun: L3TunInterface,
        relay_wss_sni: Option<String>,
        relay_wss_path: Option<String>,
    ) -> io::Result<Self> {
        Self::start_with_endpoint_introducers(
            cfg,
            tun,
            relay_wss_sni,
            relay_wss_path,
            BTreeSet::new(),
        )
        .await
    }

    /// Isolated-lab endpoint introduction is opt-in per authenticated peer identity.
    /// A self-declared public_backbone flag is not introduction authority.
    pub async fn start_with_endpoint_introducers(
        cfg: MeshDaemonConfig,
        tun: L3TunInterface,
        relay_wss_sni: Option<String>,
        relay_wss_path: Option<String>,
        trusted_endpoint_introducers: BTreeSet<NodeId>,
    ) -> io::Result<Self> {
        Self::start_with_auth(
            cfg,
            tun,
            None,
            relay_wss_sni,
            relay_wss_path,
            trusted_endpoint_introducers,
        )
        .await
    }

    /// 以显式预签发成员凭证（[`PreIssuedMeshAuth`]）启动守护进程（R413 真实身份/名册对接）。
    ///
    /// - 传入 `auth = Some(...)` 时绝不读取 `cfg.root_seed`，并在绑定任何套接字前先强制校验
    ///   `local_proof` 的根签名、网络归属、节点身份绑定与有效期（fail-closed）；
    /// - 仍完整保留默认构建的回环隔离边界，不削弱既有安全护栏。
    pub async fn start_with_auth(
        cfg: MeshDaemonConfig,
        tun: L3TunInterface,
        auth: Option<PreIssuedMeshAuth>,
        relay_wss_sni: Option<String>,
        relay_wss_path: Option<String>,
        trusted_endpoint_introducers: BTreeSet<NodeId>,
    ) -> io::Result<Self> {
        let wss_sni = relay_wss_sni.unwrap_or_else(|| DEFAULT_RELAY_WSS_SNI.to_string());
        let wss_path = relay_wss_path.unwrap_or_else(|| DEFAULT_RELAY_WSS_PATH.to_string());
        crate::wss::validate_wss_sni(&wss_sni)?;
        crate::wss::validate_wss_path(&wss_path)?;

        // Membership is self-issued from the shared root seed and outer TLS is
        // unauthenticated. Default builds may exercise only loopback fixtures.
        if !cfg!(feature = "insecure-mesh-lab")
            && (!cfg.listen_udp.ip().is_loopback()
                || cfg.relay_udp.is_some_and(|addr| !addr.ip().is_loopback())
                || cfg.relay_wss.is_some_and(|addr| !addr.ip().is_loopback())
                || cfg.peers.iter().any(|peer| {
                    peer.direct_addr
                        .is_some_and(|addr| !addr.ip().is_loopback())
                })
                || matches!(&tun, L3TunInterface::RealTun { .. }))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental mesh daemon is restricted to loopback fixtures",
            ));
        }

        let (keypair, root_pub, local_proof) = match auth {
            Some(pre) => {
                let kp = if pre.use_rfc7748_x25519 {
                    StaticKeypair::from_ed25519_seed_rfc7748(cfg.node_seed)
                } else {
                    StaticKeypair::from_ed25519_seed(cfg.node_seed)
                };
                if pre.local_proof.node_id != kp.node_id() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "mesh v2 membership proof node_id does not match local device key",
                    ));
                }
                pre.local_proof
                    .verify(
                        &pre.root_pub,
                        cfg.network_id,
                        &kp.x25519_public(),
                        now_ms(),
                        1,
                    )
                    .map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("invalid mesh v2 membership proof: {e:?}"),
                        )
                    })?;
                (kp, pre.root_pub, pre.local_proof)
            }
            None => {
                let kp = StaticKeypair::from_ed25519_seed(cfg.node_seed);
                let rp = SigningKey::from_bytes(&cfg.root_seed)
                    .verifying_key()
                    .to_bytes();
                let proof = MembershipProof::issue(
                    &cfg.root_seed,
                    cfg.network_id,
                    kp.node_id(),
                    kp.x25519_public(),
                    1,
                    u64::MAX,
                );
                (kp, rp, proof)
            }
        };

        if trusted_endpoint_introducers
            .iter()
            .any(|id| *id == keypair.node_id() || !cfg.peers.iter().any(|p| p.node_id == *id))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "endpoint introducer must be a configured remote peer",
            ));
        }
        let policy = HandshakePolicy {
            network_id: cfg.network_id,
            root_pub,
            min_epoch: 1,
        };

        let mut members = cfg.all_member_ids.clone();
        members.push(keypair.node_id());
        for p in &cfg.peers {
            members.push(p.node_id);
        }
        members.sort();
        members.dedup();

        let ipam = Arc::new(
            VirtualIpAllocator::assign_all(cfg.network_id, &members, &BTreeMap::new())
                .map_err(|e| io::Error::other(format!("ipam assign: {e:?}")))?,
        );
        let local_addr = ipam
            .get(&keypair.node_id())
            .ok_or_else(|| io::Error::other("local virtual IP missing"))?;

        let udp_socket = Arc::new(bind_udp_socket(cfg.listen_udp, true)?);
        let listen_addr = udp_socket.local_addr()?;

        let mut peer_map = HashMap::new();
        let mut short_map = HashMap::new();
        for &m in &members {
            short_map.insert(m.short_id(), m);
        }
        for pb in &cfg.peers {
            if pb.node_id == keypair.node_id() {
                continue;
            }
            peer_map.insert(
                pb.node_id,
                Arc::new(Mutex::new(PeerRuntime::new(pb.clone(), cfg.fec_mode))),
            );
        }

        let lsdb = LinkStateDb::new(keypair.node_id(), members.iter().copied());
        let routing = Arc::new(lsdb.compute_routing_table());
        let expected_routes = members.len().saturating_sub(1);
        let started_at_ms = now_ms();
        let (wss_tx, wss_rx) = if cfg.relay_wss.is_some() {
            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let restored_lsa_seq = Self::restore_lsa_seq(&cfg);
        let lsa_seq_store = Self::open_lsa_seq_store(&cfg);
        let shared = Arc::new(SharedState {
            cfg,
            trusted_endpoint_introducers,
            introduced_probe_budget: Mutex::new(IntroducedProbeBudget::default()),
            policy,
            keypair,
            local_proof,
            local_addr,
            udp_socket,
            tun: Arc::new(tun),
            peers: RwLock::new(peer_map),
            session_to_peer: RwLock::new(HashMap::new()),
            short_to_node: RwLock::new(short_map),
            ipam,
            lsdb: RwLock::new(lsdb),
            last_lsa_seq: RwLock::new(HashMap::new()),
            routing: RwLock::new(routing),
            lsa_seq: AtomicU64::new(restored_lsa_seq),
            lsa_seq_store,
            started_at_ms,
            expected_routes,
            relay_wss_tx: wss_tx,
            metrics: DaemonMetrics::default(),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 若配置了 443 复用中继，立即用 Ed25519 签名注册本机 NodeId
        if let Some(relay_addr) = shared.cfg.relay_udp {
            let reg = encode_signed_register_now(&shared.cfg.node_seed);
            let _ = shared.udp_socket.send_to(&reg, relay_addr).await;
        }

        // 若配置了 WSS(443) 中继回退通道，拉起加密长连收发循环（UDP 被封时无缝接管）
        if let (Some(wss_addr), Some(mut out_rx)) = (shared.cfg.relay_wss, wss_rx) {
            let st = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                const MIN_BACKOFF_MS: u64 = 200;
                const MAX_BACKOFF_MS: u64 = 30_000;
                let mut backoff_ms = MIN_BACKOFF_MS;
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    let Ok(mut stream) =
                        crate::wss::connect_wss(wss_addr, &wss_sni, &wss_path).await
                    else {
                        let wait = Duration::from_millis(backoff_ms);
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                        tokio::select! {
                            _ = rx.changed() => break,
                            _ = tokio::time::sleep(wait) => continue,
                        }
                    };
                    let reg = encode_signed_register_now(&st.cfg.node_seed);
                    if crate::wss::write_ws_binary(&mut stream, &reg, true)
                        .await
                        .is_err()
                    {
                        let wait = Duration::from_millis(backoff_ms);
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                        tokio::select! {
                            _ = rx.changed() => break,
                            _ = tokio::time::sleep(wait) => continue,
                        }
                    }
                    backoff_ms = MIN_BACKOFF_MS;
                    loop {
                        tokio::select! {
                            _ = rx.changed() => return,
                            maybe_out = out_rx.recv() => {
                                let Some(frame) = maybe_out else { return };
                                if crate::wss::write_ws_binary(&mut stream, &frame, true).await.is_err() {
                                    break;
                                }
                            }
                            maybe_in = crate::wss::read_ws_binary_checked(&mut stream, Some(false)) => {
                                let Ok(frame) = maybe_in else { break };
                                handle_udp_datagram(&st, &frame, wss_addr).await;
                            }
                        }
                    }
                }
            });
        }

        // 1. UDP 入站收包循环（握手 + 加密 DataL3 + RS-FEC + Control OSPF + Keepalive）
        {
            let st = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = st.udp_socket.recv_from(&mut buf) => {
                            let Ok((n, src)) = res else { continue };
                            handle_udp_datagram(&st, &buf[..n], src).await;
                        }
                    }
                }
            });
        }

        // 2. TUN / L3 出站读包循环
        {
            let st = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = st.tun.read_packet() => {
                            match res {
                                Ok(Some(pkt)) => {
                                    let _ = route_and_send_l3(&st, st.keypair.node_id(), &pkt, None).await;
                                }
                                _ => break,
                            }
                        }
                    }
                }
            });
        }

        // 3. 握手重试 / 中继保活 / RTT 探活 / OSPF LSA 周期同步循环
        // Router 节点使用 50ms 细粒度 tick 实现 < 300ms 快速切链故障检测；Leaf 保持 200ms 以节省移动端电量。
        {
            let st = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            let tick_ms = if st.cfg.role == NodeRole::Leaf {
                200
            } else {
                50
            };
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(tick_ms));
                let mut round: u64 = 0;
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        _ = tick.tick() => {
                            round += 1;
                            maintenance_tick(&st, round).await;
                        }
                    }
                }
            });
        }

        // 4. FEC 部分块冲刷循环（10ms）：避免小窗口 TCP 在丢包时因凑不满 k 片触发 200ms+ RTO
        {
            let st = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(10));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        _ = tick.tick() => {
                            flush_pending_fec(&st).await;
                        }
                    }
                }
            });
        }

        Ok(Self {
            shared,
            listen_addr,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn node_id(&self) -> NodeId {
        self.shared.keypair.node_id()
    }

    pub fn virtual_address(&self) -> NodeAddress {
        self.shared.local_addr
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// 模拟/触发直连链路断开（供 `<300ms` 切中继/备路径测试调用）。
    pub async fn drop_direct_path_for_peer(&self, peer_id: NodeId) {
        if let Some(p) = self.shared.peers.read().await.get(&peer_id).cloned() {
            let mut guard = p.lock().await;
            guard.direct_addr = None;
            guard.verified_direct_rx = None;
            guard.introduced_endpoint.clear();
            if self.shared.cfg.relay_udp.is_some() {
                guard.active_path = Some(ActivePath::Relay);
            }
        }
    }

    pub async fn status(&self) -> DaemonStatusSnapshot {
        let mut established = Vec::new();
        let peers_snapshot: Vec<Arc<Mutex<PeerRuntime>>> =
            self.shared.peers.read().await.values().cloned().collect();
        for p in peers_snapshot {
            let g = p.lock().await;
            if g.session.is_some() {
                established.push(g.bootstrap.name.clone());
            }
        }
        established.sort();
        let route_count = self.shared.routing.read().await.routes.len();
        let conv = self
            .shared
            .metrics
            .ospf_converged_ms
            .load(Ordering::Relaxed);
        DaemonStatusSnapshot {
            node_name: self.shared.cfg.node_name.clone(),
            virtual_ipv4: Ipv4Addr::from(self.shared.local_addr.ipv4.0).to_string(),
            virtual_ipv6: std::net::Ipv6Addr::from(self.shared.local_addr.ipv6.0).to_string(),
            role: format!("{:?}", self.shared.cfg.role),
            listen_udp: self.listen_addr.to_string(),
            established_peers: established,
            route_count,
            ospf_convergence_ms: (conv > 0).then_some(conv),
            tx_l3_packets: self.shared.metrics.tx_l3.load(Ordering::Relaxed),
            rx_l3_packets: self.shared.metrics.rx_l3.load(Ordering::Relaxed),
            forwarded_hops: self.shared.metrics.forwarded_hops.load(Ordering::Relaxed),
            fec_recovered_packets: self.shared.metrics.fec_recovered.load(Ordering::Relaxed),
            rejected_endpoint_announcements: self
                .shared
                .metrics
                .rejected_endpoint_announcements
                .load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for MeshDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn send_bytes_to_peer(
    st: &SharedState,
    peer_id: NodeId,
    path: Option<ActivePath>,
    direct_addr: Option<SocketAddr>,
    bytes: &[u8],
) -> io::Result<()> {
    match path {
        Some(ActivePath::Direct(addr)) => {
            st.udp_socket.send_to(bytes, addr).await?;
            Ok(())
        }
        Some(ActivePath::Relay) => {
            if let Some(relay) = st.cfg.relay_udp {
                let env = encode_forward(peer_id, bytes);
                if st.udp_socket.send_to(&env, relay).await.is_ok() {
                    return Ok(());
                }
                if let Some(ref wss_tx) = st.relay_wss_tx {
                    return wss_tx.try_send(env).map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "wss relay queue full")
                    });
                }
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "udp relay send failed",
                ))
            } else if let Some(ref wss_tx) = st.relay_wss_tx {
                let env = encode_forward(peer_id, bytes);
                wss_tx
                    .try_send(env)
                    .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "wss relay queue full"))
            } else if let Some(addr) = direct_addr {
                st.udp_socket.send_to(bytes, addr).await?;
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::NotConnected, "no peer path"))
            }
        }
        None => {
            if let Some(addr) = direct_addr {
                st.udp_socket.send_to(bytes, addr).await?;
                Ok(())
            } else if let Some(relay) = st.cfg.relay_udp {
                let env = encode_forward(peer_id, bytes);
                if st.udp_socket.send_to(&env, relay).await.is_ok() {
                    return Ok(());
                }
                if let Some(ref wss_tx) = st.relay_wss_tx {
                    return wss_tx.try_send(env).map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "wss relay queue full")
                    });
                }
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "udp relay send failed",
                ))
            } else if let Some(ref wss_tx) = st.relay_wss_tx {
                let env = encode_forward(peer_id, bytes);
                wss_tx
                    .try_send(env)
                    .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "wss relay queue full"))
            } else {
                Err(io::Error::new(io::ErrorKind::NotConnected, "no peer path"))
            }
        }
    }
}

async fn maintenance_tick(st: &SharedState, round: u64) {
    let now = now_ms();
    if round % 25 == 1 {
        if let Some(relay) = st.cfg.relay_udp {
            let _ = st
                .udp_socket
                .send_to(&encode_signed_register_now(&st.cfg.node_seed), relay)
                .await;
        }
    }

    let peer_list: Vec<(NodeId, Arc<Mutex<PeerRuntime>>)> = st
        .peers
        .read()
        .await
        .iter()
        .map(|(&id, p)| (id, Arc::clone(p)))
        .collect();

    let mut neighbors = Vec::new();
    let mut any_established = false;
    let mut topology_changed = false;

    for (peer_id, peer_arc) in peer_list {
        let mut guard = peer_arc.lock().await;
        if guard.session.is_none() {
            // 确定性发起规则：
            // - NodeId 较小一侧在有直连或中继时立即主动发起（优先避免双侧同时握手）；
            // - NodeId 较大一侧若显式配置了直连地址（例如连向无出站地址的被动路由器/中继汇聚节点），
            //   自第 2 个 tick 起主动发起，兼容非对称/被动路由器拓扑。
            let has_relay = st.cfg.relay_udp.is_some() || st.cfg.relay_wss.is_some();
            let instant = Instant::now();
            let has_candidate =
                guard.direct_addr.is_none() && guard.introduced_endpoint.live(instant).is_some();
            let has_direct = guard.direct_addr.is_some() || has_candidate;
            let should_initiate = if st.keypair.node_id() < peer_id {
                has_direct || has_relay
            } else {
                has_direct && round >= 2
            };
            if should_initiate {
                let try_relay = has_relay && (!has_direct || round.is_multiple_of(2));
                let candidate_addr = if has_candidate && !try_relay {
                    let Some(candidate) = guard.introduced_endpoint.claim(instant) else {
                        continue;
                    };
                    if !st
                        .introduced_probe_budget
                        .lock()
                        .await
                        .claim(candidate.introducer, Instant::now())
                    {
                        continue;
                    }
                    if Instant::now() >= candidate.expires_at {
                        continue;
                    }
                    Some(candidate)
                } else {
                    None
                };
                let mut entropy = [0u8; 32];
                if getrandom::fill(&mut entropy).is_ok() {
                    let mut sid_bytes = [0u8; 8];
                    let _ = getrandom::fill(&mut sid_bytes);
                    let local_sid = SessionId(u64::from_be_bytes(sid_bytes).max(1));
                    let caps = HardwareCaps {
                        aes_hw: true,
                        allow_plaintext_intra_vpc: false,
                    };
                    if let Ok((init_st, init_msg)) = initiate_handshake(
                        st.policy,
                        &st.keypair,
                        st.local_proof.clone(),
                        caps,
                        local_sid,
                        guard.bootstrap.x25519_public,
                        entropy,
                    ) {
                        if let Ok(encoded) = postcard::to_allocvec(&init_msg) {
                            let mut pkt = Vec::with_capacity(4 + encoded.len());
                            pkt.extend_from_slice(&MAGIC_HS_INIT);
                            pkt.extend_from_slice(&encoded);
                            let direct = guard.direct_addr;
                            let path = guard.active_path;
                            guard.pending_init = Some((init_st, init_msg));
                            drop(guard);
                            st.session_to_peer.write().await.insert(local_sid, peer_id);
                            // 每次 tick 仅发单条 HandshakeInit，奇数轮优先直连、偶数轮经中继，
                            // 防止同轮双发导致响应端覆写已建会话。
                            if try_relay {
                                let _ = send_bytes_to_peer(
                                    st,
                                    peer_id,
                                    Some(ActivePath::Relay),
                                    None,
                                    &pkt,
                                )
                                .await;
                            } else if let Some(candidate) = candidate_addr {
                                // An introduction may only carry an authenticated
                                // handshake attempt. Never use it as an active
                                // route for application packets.
                                if Instant::now() < candidate.expires_at {
                                    let _ = st.udp_socket.send_to(&pkt, candidate.addr).await;
                                }
                            } else {
                                let _ = send_bytes_to_peer(st, peer_id, path, direct, &pkt).await;
                            }
                            continue;
                        }
                    }
                }
            }
            continue;
        }

        any_established = true;
        // 故障切换检测：若当前走 Direct 但直连静默 > 300ms 且有 Relay，立即切至 Relay
        if matches!(guard.active_path, Some(ActivePath::Direct(_)))
            && (st.cfg.relay_udp.is_some() || st.cfg.relay_wss.is_some())
            && guard.last_direct_rx_ms > 0
            && now.saturating_sub(guard.last_direct_rx_ms) > 300
        {
            guard.active_path = Some(ActivePath::Relay);
        }

        let dead_ms = if st.cfg.role == NodeRole::Leaf {
            900
        } else {
            220
        };
        let link_up =
            guard.last_any_rx_ms == 0 || now.saturating_sub(guard.last_any_rx_ms) <= dead_ms;
        if link_up != guard.last_link_up {
            guard.last_link_up = link_up;
            topology_changed = true;
        }
        neighbors.push(NeighborLink {
            peer: peer_id,
            rtt_ms: guard.rtt_ms,
            loss_rate: guard.effective_tx_loss(),
            metered: false,
            up: link_up,
        });

        // 加密 Keepalive Ping（Router 每 100ms、Leaf 每 400ms；附带下行丢包千分比驱动双向按跳 FEC）
        if round.is_multiple_of(2) {
            let mut ping = [0u8; 11];
            ping[0] = PING_KIND;
            ping[1..9].copy_from_slice(&now.to_be_bytes());
            let loss_pm = (guard.loss_rate.clamp(0.0, 1.0) * 1000.0).round() as u16;
            ping[9..11].copy_from_slice(&loss_pm.to_be_bytes());
            if let Some(sess) = guard.session.as_mut() {
                if let Ok(pkt) = sess.seal_packet(FrameType::Keepalive, 0, None, &ping) {
                    let path = guard.active_path;
                    let direct = guard.direct_addr;
                    drop(guard);
                    let _ = send_bytes_to_peer(st, peer_id, path, direct, &pkt).await;
                }
            }
        }
    }

    // 每 ~600ms 周期同步一次 OSPF LSA；一旦检测到邻居链路 Up/Down 跳变立即发布并泛洪以消除黑洞
    let lsa_period = if st.cfg.role == NodeRole::Leaf { 3 } else { 12 };
    if any_established && (topology_changed || round % lsa_period == 1) {
        let seq = st.lsa_seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(store) = &st.lsa_seq_store {
            store.save(seq);
        }
        let proxy_subnets: Vec<SubnetAnnouncement> = st
            .cfg
            .proxy_subnets
            .iter()
            .map(|&cidr| SubnetAnnouncement {
                cidr,
                // 默认 fail-closed：未显式配置来源白名单时拒绝所有跨节点子网代理流量
                allowed_sources: Some(std::collections::BTreeSet::new()),
            })
            .collect();
        let lsa = LinkStateAdvertisement {
            origin: st.keypair.node_id(),
            seq,
            role: st.cfg.role,
            public_backbone: st.cfg.public_backbone,
            neighbors,
            proxy_subnets,
        };
        let _ = st.lsdb.write().await.apply_lsa(lsa.clone());
        st.last_lsa_seq.write().await.insert(lsa.origin, lsa.seq);
        let new_rt = Arc::new(st.lsdb.read().await.compute_routing_table());
        let rlen = new_rt.routes.len();
        *st.routing.write().await = new_rt;
        if st.expected_routes > 0 && rlen >= st.expected_routes {
            let elapsed = now_ms().saturating_sub(st.started_at_ms).max(1);
            let _ = st.metrics.ospf_converged_ms.compare_exchange(
                0,
                elapsed,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        if let Some((sig_lo, sig_hi)) = sign_lsa(&st.cfg.node_seed, &lsa) {
            flood_signed_lsa_to_peers(st, &lsa, sig_lo, sig_hi, None).await;
        }
    }

    // 公网骨干节点每 ~500ms/1s 向已建连邻居交换彼此观测到的公网反射 UDP 端点，触发双向加密直连打洞（R403）。
    if st.cfg.public_backbone && round.is_multiple_of(5) {
        broadcast_peer_endpoints(st).await;
    }

    // 若配置了 status_file，每 1 秒刷新 JSON 状态文件
    if round.is_multiple_of(5) {
        if let Some(ref path) = st.cfg.status_file {
            let mut established = Vec::new();
            let peers_snap: Vec<Arc<Mutex<PeerRuntime>>> =
                st.peers.read().await.values().cloned().collect();
            for p in peers_snap {
                let g = p.lock().await;
                if g.session.is_some() {
                    established.push(g.bootstrap.name.clone());
                }
            }
            established.sort();
            let conv = st.metrics.ospf_converged_ms.load(Ordering::Relaxed);
            let snap = DaemonStatusSnapshot {
                node_name: st.cfg.node_name.clone(),
                virtual_ipv4: Ipv4Addr::from(st.local_addr.ipv4.0).to_string(),
                virtual_ipv6: std::net::Ipv6Addr::from(st.local_addr.ipv6.0).to_string(),
                role: format!("{:?}", st.cfg.role),
                listen_udp: st
                    .udp_socket
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                established_peers: established,
                route_count: st.routing.read().await.routes.len(),
                ospf_convergence_ms: (conv > 0).then_some(conv),
                tx_l3_packets: st.metrics.tx_l3.load(Ordering::Relaxed),
                rx_l3_packets: st.metrics.rx_l3.load(Ordering::Relaxed),
                forwarded_hops: st.metrics.forwarded_hops.load(Ordering::Relaxed),
                fec_recovered_packets: st.metrics.fec_recovered.load(Ordering::Relaxed),
                rejected_endpoint_announcements: st
                    .metrics
                    .rejected_endpoint_announcements
                    .load(Ordering::Relaxed),
            };
            if let Ok(json) = serde_json::to_string_pretty(&snap) {
                let _ = std::fs::write(path, json);
            }
        }
    }
}

async fn flood_signed_lsa_to_peers(
    st: &SharedState,
    lsa: &LinkStateAdvertisement,
    sig_lo: [u8; 32],
    sig_hi: [u8; 32],
    exclude: Option<NodeId>,
) {
    let Ok(ctrl_bytes) = ControlEnvelope::SignedLsa {
        lsa: lsa.clone(),
        sig_lo,
        sig_hi,
    }
    .encode() else {
        return;
    };
    let peers: Vec<(NodeId, Arc<Mutex<PeerRuntime>>)> = st
        .peers
        .read()
        .await
        .iter()
        .filter(|(&id, _)| Some(id) != exclude && id != lsa.origin)
        .map(|(&id, p)| (id, Arc::clone(p)))
        .collect();
    for (pid, p) in peers {
        let mut g = p.lock().await;
        let path = g.active_path;
        let direct = g.direct_addr;
        if let Some(sess) = g.session.as_mut() {
            if let Ok(pkt) = sess.seal_packet(FrameType::Control, 0, None, &ctrl_bytes) {
                drop(g);
                let _ = send_bytes_to_peer(st, pid, path, direct, &pkt).await;
            }
        }
    }
}

/// 由 `public_backbone` 节点向已建连的每对节点交换对方观测到的 UDP 源地址（R403 反射端点交换）。
async fn broadcast_peer_endpoints(st: &SharedState) {
    let peers: Vec<(NodeId, Arc<Mutex<PeerRuntime>>)> = st
        .peers
        .read()
        .await
        .iter()
        .map(|(&id, p)| (id, Arc::clone(p)))
        .collect();
    let mut observed: Vec<(NodeId, SocketAddr)> = Vec::with_capacity(peers.len());
    for (id, p) in &peers {
        let g = p.lock().await;
        if g.session.is_some() {
            if let Some((addr, verified_at)) = g.verified_direct_rx {
                if verified_at.elapsed() <= Duration::from_secs(2) && g.direct_addr == Some(addr) {
                    observed.push((*id, addr));
                }
            }
        }
    }
    if observed.len() < 2 {
        return;
    }
    for (dst_id, dst_arc) in peers {
        for &(other_id, other_addr) in &observed {
            if other_id == dst_id {
                continue;
            }
            let Ok(ctrl_bytes) = (ControlEnvelope::PeerEndpoint {
                peer: other_id,
                addr: other_addr,
            })
            .encode() else {
                continue;
            };
            let mut g = dst_arc.lock().await;
            let path = g.active_path;
            let direct = g.direct_addr;
            if let Some(sess) = g.session.as_mut() {
                if let Ok(pkt) = sess.seal_packet(FrameType::Control, 0, None, &ctrl_bytes) {
                    drop(g);
                    let _ = send_bytes_to_peer(st, dst_id, path, direct, &pkt).await;
                }
            }
        }
    }
}

async fn handle_udp_datagram(st: &SharedState, data: &[u8], src: SocketAddr) {
    let now = now_ms();
    let from_relay = st.cfg.relay_udp == Some(src) || st.cfg.relay_wss == Some(src);

    if decode_relay_packet(data) == Some(RelayPacket::RegisteredAck) {
        return;
    }

    // 1. HandshakeInit
    if data.len() > 4 && data[0..4] == MAGIC_HS_INIT {
        let Ok(init_msg) = postcard::from_bytes::<HandshakeInit>(&data[4..]) else {
            return;
        };
        let mut entropy = [0u8; 32];
        let mut sid_bytes = [0u8; 8];
        if getrandom::fill(&mut entropy).is_err() || getrandom::fill(&mut sid_bytes).is_err() {
            return;
        }
        let local_sid = SessionId(u64::from_be_bytes(sid_bytes).max(1));
        let caps = HardwareCaps {
            aes_hw: true,
            allow_plaintext_intra_vpc: false,
        };
        let Ok((sess, resp_msg)) = respond_handshake(
            st.policy,
            &st.keypair,
            st.local_proof.clone(),
            caps,
            local_sid,
            &init_msg,
            entropy,
            now,
        ) else {
            return;
        };
        let peer_id = sess.peer_node_id();
        let peer_arc = st.peers.read().await.get(&peer_id).cloned();
        let Some(peer_arc) = peer_arc else { return };
        {
            let mut g = peer_arc.lock().await;
            // 已有活跃会话且近 2 秒内收到过包，忽略重复/乱序到达的 HandshakeInit，防止覆写会话密钥
            if g.session.is_some() && now.saturating_sub(g.last_any_rx_ms) < 2_000 {
                return;
            }
            // 同时发起握手时由 NodeId 较小的一侧保持发起方身份，忽略较大一侧的并行 Init；
            // 但 Init 已通过 MembershipProof 鉴权，若来自直连（如对称 NAT 打洞新端口），仍记录源地址供下一轮握手直达。
            if g.session.is_none() && g.pending_init.is_some() && st.keypair.node_id() < peer_id {
                if !from_relay {
                    g.direct_addr = Some(src);
                }
                return;
            }
            g.session = Some(sess);
            g.pending_init = None;
            g.last_any_rx_ms = now;
            if from_relay {
                if g.active_path.is_none() {
                    g.active_path = Some(ActivePath::Relay);
                }
            } else {
                g.direct_addr = Some(src);
                g.active_path = Some(ActivePath::Direct(src));
                g.last_direct_rx_ms = now;
                g.introduced_endpoint.clear();
            }
        }
        st.session_to_peer.write().await.insert(local_sid, peer_id);

        if let Ok(encoded) = postcard::to_allocvec(&resp_msg) {
            let mut pkt = Vec::with_capacity(4 + 32 + encoded.len());
            pkt.extend_from_slice(&MAGIC_HS_RESP);
            pkt.extend_from_slice(&st.keypair.node_id().0);
            pkt.extend_from_slice(&encoded);
            if from_relay {
                let _ = send_bytes_to_peer(st, peer_id, Some(ActivePath::Relay), None, &pkt).await;
            } else {
                let _ = st.udp_socket.send_to(&pkt, src).await;
            }
        }
        return;
    }

    // 2. HandshakeResp（4B magic + 32B responder NodeId + postcard(HandshakeResp)）
    if data.len() > 36 && data[0..4] == MAGIC_HS_RESP {
        let mut responder_bytes = [0u8; 32];
        responder_bytes.copy_from_slice(&data[4..36]);
        let responder_id = NodeId(responder_bytes);
        let Ok(resp_msg) = postcard::from_bytes::<HandshakeResp>(&data[36..]) else {
            return;
        };
        let Some(peer_arc) = st.peers.read().await.get(&responder_id).cloned() else {
            return;
        };
        let mut g = peer_arc.lock().await;
        if g.session.is_some() && now.saturating_sub(g.last_any_rx_ms) < 2_000 {
            return;
        }
        if let Some((init_st, _)) = g.pending_init.take() {
            if let Ok(sess) = init_st.finish(&resp_msg, now) {
                let local_sid = sess.local_session();
                g.session = Some(sess);
                g.last_any_rx_ms = now;
                if from_relay {
                    if g.active_path.is_none() {
                        g.active_path = Some(ActivePath::Relay);
                    }
                } else {
                    g.direct_addr = Some(src);
                    g.active_path = Some(ActivePath::Direct(src));
                    g.last_direct_rx_ms = now;
                    g.introduced_endpoint.clear();
                }
                drop(g);
                st.session_to_peer
                    .write()
                    .await
                    .insert(local_sid, responder_id);
            }
        }
        return;
    }

    // 3. 24B 定长加密帧（按 SessionId 查表，支持跨路径/切网无缝迁移）
    if data.len() < HEADER_LEN || (data[0] >> 4) != WIRE_VERSION {
        return;
    }
    let Ok(peek) = FrameHeader::decode(data) else {
        return;
    };
    let Some(peer_id) = st
        .session_to_peer
        .read()
        .await
        .get(&peek.session_id)
        .copied()
    else {
        return;
    };
    let Some(peer_arc) = st.peers.read().await.get(&peer_id).cloned() else {
        return;
    };

    let (hdr, payload, recovered_l3) = {
        let mut g = peer_arc.lock().await;
        let Some(sess) = g.session.as_mut() else {
            return;
        };
        let Ok((hdr, payload)) = sess.open_packet(data) else {
            return;
        };
        g.last_any_rx_ms = now;
        if from_relay {
            // 若对端切到了中继且直连无回包，同步回程也切到中继
            if g.last_direct_rx_ms == 0 || now.saturating_sub(g.last_direct_rx_ms) > 250 {
                g.active_path = Some(ActivePath::Relay);
            }
        } else {
            g.direct_addr = Some(src);
            g.active_path = Some(ActivePath::Direct(src));
            g.last_direct_rx_ms = now;
            // Only a successfully decrypted direct network packet proves
            // this observation; bootstrap/introduction addresses do not.
            g.verified_direct_rx = Some((src, Instant::now()));
            g.introduced_endpoint.clear();
        }
        g.note_rx_counter(hdr.counter, st.cfg.fec_mode, now);

        let mut recovered = Vec::new();
        if hdr.frame_type == FrameType::FecShard {
            let (items, rec_cnt) = g.fec_receiver.on_wire_shard_with_stats(&payload);
            if rec_cnt > 0 {
                st.metrics
                    .fec_recovered
                    .fetch_add(rec_cnt as u64, Ordering::Relaxed);
            }
            recovered = items;
        }
        (hdr, payload, recovered)
    };

    match hdr.frame_type {
        FrameType::DataL3 => {
            handle_inbound_l3(st, peer_id, hdr.hop, &payload).await;
        }
        FrameType::FecShard => {
            for inner in recovered_l3 {
                // FEC 分片内嵌了完整的内部包（首 4 字节可选 hop_ttl+dst 或直接原始 IP）
                if inner.len() >= 5 && inner[0] == 0xff {
                    let hop = HopHeader {
                        ttl: inner[1],
                        dst: NodeShortId([inner[2], inner[3], inner[4]]),
                    };
                    handle_inbound_l3(st, peer_id, Some(hop), &inner[5..]).await;
                } else {
                    handle_inbound_l3(st, peer_id, hdr.hop, &inner).await;
                }
            }
        }
        FrameType::Control => {
            match ControlEnvelope::decode(&payload) {
                Ok(ControlEnvelope::SignedLsa {
                    lsa,
                    sig_lo,
                    sig_hi,
                }) => {
                    if !verify_lsa_signature(&lsa, &sig_lo, &sig_hi) {
                        return;
                    }
                    let last_seq = st.last_lsa_seq.read().await.get(&lsa.origin).copied();
                    if !check_lsa_seq_safe(last_seq, lsa.seq) {
                        return;
                    }
                    let should_flood = st.lsdb.write().await.apply_lsa(lsa.clone());
                    if should_flood {
                        st.last_lsa_seq.write().await.insert(lsa.origin, lsa.seq);
                    }
                    let new_rt = Arc::new(st.lsdb.read().await.compute_routing_table());
                    let rlen = new_rt.routes.len();
                    *st.routing.write().await = new_rt;
                    if st.expected_routes > 0 && rlen >= st.expected_routes {
                        let elapsed = now_ms().saturating_sub(st.started_at_ms).max(1);
                        let _ = st.metrics.ospf_converged_ms.compare_exchange(
                            0,
                            elapsed,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        );
                    }
                    if should_flood && st.cfg.role == NodeRole::Router {
                        flood_signed_lsa_to_peers(st, &lsa, sig_lo, sig_hi, Some(peer_id)).await;
                    }
                }
                Ok(ControlEnvelope::PeerEndpoint {
                    peer: target_peer,
                    addr,
                }) => {
                    // peer_id comes from the successfully authenticated
                    // session above, never from the advertised target or LSA.
                    if !st.trusted_endpoint_introducers.contains(&peer_id) {
                        st.metrics
                            .rejected_endpoint_announcements
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    if target_peer == st.keypair.node_id()
                        || target_peer == peer_id
                        || addr.port() == 0
                        || addr.ip().is_unspecified()
                        || addr.ip().is_multicast()
                        || addr.ip() == std::net::IpAddr::V4(Ipv4Addr::BROADCAST)
                    {
                        return;
                    }
                    if !cfg!(feature = "insecure-mesh-lab") && !addr.ip().is_loopback() {
                        return;
                    }
                    let Some(target_arc) = st.peers.read().await.get(&target_peer).cloned() else {
                        return;
                    };
                    let mut g = target_arc.lock().await;
                    let instant = Instant::now();
                    // Never override an explicit bootstrap endpoint or a
                    // recently authenticated direct observation.
                    if g.bootstrap.direct_addr.is_some()
                        || g.verified_direct_rx.is_some_and(|(_, at)| {
                            instant.saturating_duration_since(at) <= Duration::from_millis(500)
                        })
                    {
                        return;
                    }
                    g.introduced_endpoint.offer(addr, peer_id, instant);
                    if g.session.is_none() {
                        // Maintenance may initiate an authenticated handshake,
                        // but this transient candidate is not a route.
                        return;
                    }
                    if let Some(candidate) = g.introduced_endpoint.claim(instant) {
                        if !st
                            .introduced_probe_budget
                            .lock()
                            .await
                            .claim(candidate.introducer, Instant::now())
                        {
                            return;
                        }
                        let loss_pm = (g.loss_rate.clamp(0.0, 1.0) * 1000.0).round() as u16;
                        if let Some(sess) = g.session.as_mut() {
                            let mut ping = [0u8; 11];
                            ping[0] = PING_KIND;
                            ping[1..9].copy_from_slice(&now.to_be_bytes());
                            ping[9..11].copy_from_slice(&loss_pm.to_be_bytes());
                            if let Ok(pkt) = sess.seal_packet(FrameType::Keepalive, 0, None, &ping)
                            {
                                drop(g);
                                if Instant::now() < candidate.expires_at {
                                    let _ = st.udp_socket.send_to(&pkt, candidate.addr).await;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        FrameType::Keepalive if payload.len() >= 9 => {
            let ts = u64::from_be_bytes(payload[1..9].try_into().unwrap());
            let remote_loss = if payload.len() >= 11 {
                Some(f32::from(u16::from_be_bytes([payload[9], payload[10]])) / 1000.0)
            } else {
                None
            };
            if payload[0] == PING_KIND {
                let mut g = peer_arc.lock().await;
                if let Some(rl) = remote_loss {
                    g.remote_loss_rate = rl;
                    if st.cfg.fec_mode == FecMode::Auto {
                        let eff = g.effective_tx_loss();
                        g.fec_sender.update_loss(eff, now);
                    }
                }
                let mut pong = [0u8; 11];
                pong[0] = PONG_KIND;
                pong[1..9].copy_from_slice(&ts.to_be_bytes());
                let loss_pm = (g.loss_rate.clamp(0.0, 1.0) * 1000.0).round() as u16;
                pong[9..11].copy_from_slice(&loss_pm.to_be_bytes());
                let path = g.active_path;
                let direct = g.direct_addr;
                if let Some(sess) = g.session.as_mut() {
                    if let Ok(pkt) = sess.seal_packet(FrameType::Keepalive, 0, None, &pong) {
                        drop(g);
                        let _ = send_bytes_to_peer(st, peer_id, path, direct, &pkt).await;
                    }
                }
            } else if payload[0] == PONG_KIND {
                let rtt = now.saturating_sub(ts) as f32;
                let mut g = peer_arc.lock().await;
                g.rtt_ms = g.rtt_ms * 0.7 + rtt.max(0.5) * 0.3;
                if let Some(rl) = remote_loss {
                    g.remote_loss_rate = rl;
                    if st.cfg.fec_mode == FecMode::Auto {
                        let eff = g.effective_tx_loss();
                        g.fec_sender.update_loss(eff, now);
                    }
                }
            }
        }
        _ => {}
    }
}

async fn handle_inbound_l3(
    st: &SharedState,
    from_peer: NodeId,
    hop: Option<HopHeader>,
    raw_ip: &[u8],
) {
    let local_short = st.keypair.node_id().short_id();
    if let Some(h) = hop {
        if h.dst != local_short {
            if st.cfg.role != NodeRole::Router || h.ttl <= 1 {
                return;
            }
            let next_hop = HopHeader {
                ttl: h.ttl - 1,
                dst: h.dst,
            };
            st.metrics.forwarded_hops.fetch_add(1, Ordering::Relaxed);
            let _ = route_and_send_l3(st, from_peer, raw_ip, Some(next_hop)).await;
            return;
        }
    }
    // 交付本地 TUN 前强制核验：非网内虚拟 IP 目标（如代理子网）必须经过统一 fail-closed 源节点 ACL 检查，
    // 防止任意已入网节点伪造指向网关的 HopHeader 或 hop=None 绕过子网 ACL。
    let rt = st.routing.read().await.clone();
    if !check_subnet_acl_fail_closed(&st.ipam, &rt, raw_ip, from_peer) {
        return;
    }
    st.metrics.rx_l3.fetch_add(1, Ordering::Relaxed);
    let _ = st.tun.write_packet(raw_ip).await;
}

async fn route_and_send_l3(
    st: &SharedState,
    src_node: NodeId,
    raw_ip: &[u8],
    existing_hop: Option<HopHeader>,
) -> io::Result<()> {
    let Some(meta) = parse_l3_packet(raw_ip) else {
        return Ok(());
    };
    let local_id = st.keypair.node_id();

    let (dst_node, next_hop_id) = if let Some(h) = existing_hop {
        let Some(dst) = st.short_to_node.read().await.get(&h.dst).copied() else {
            return Ok(());
        };
        let rt = st.routing.read().await.clone();
        // 对非网内虚拟地址的转发包统一调用共享 fail-closed 子网 ACL 门禁。
        if !check_subnet_acl_fail_closed(&st.ipam, &rt, raw_ip, src_node) {
            return Ok(());
        }
        let nh = rt.next_hop_for(&dst).map(|r| r.next_hop).unwrap_or(dst);
        (dst, nh)
    } else {
        let mesh_dst = match meta {
            L3PacketMeta::Ipv4 { dst, .. } => st.ipam.lookup_v4(dst),
            L3PacketMeta::Ipv6 { dst, .. } => st.ipam.lookup_v6(dst),
        };
        if let Some(dst) = mesh_dst {
            if dst == local_id {
                return st.tun.write_packet(raw_ip).await;
            }
            let rt = st.routing.read().await.clone();
            let nh = rt.next_hop_for(&dst).map(|r| r.next_hop).unwrap_or(dst);
            (dst, nh)
        } else if let L3PacketMeta::Ipv4 { dst, .. } = meta {
            let rt = st.routing.read().await.clone();
            match rt.lookup_subnet(dst.0, &src_node) {
                SubnetRouteDecision::Forward {
                    gateway_node,
                    next_hop,
                    ..
                } => (gateway_node, next_hop),
                _ => return Ok(()),
            }
        } else {
            return Ok(());
        }
    };

    let Some(peer_arc) = st.peers.read().await.get(&next_hop_id).cloned() else {
        return Ok(());
    };

    let hop = existing_hop.unwrap_or(HopHeader {
        ttl: DEFAULT_HOP_TTL,
        dst: dst_node.short_id(),
    });

    let (pkts_to_send, path, direct) = {
        let mut g = peer_arc.lock().await;
        let path = g.active_path;
        let direct = g.direct_addr;
        let loss = g.effective_tx_loss();
        let fec_enabled = g.fec_sender.config().enabled;
        let dup_small = st.cfg.fec_mode != FecMode::ForceHigh
            && AdaptiveFecPolicy::should_duplicate_small_packet(raw_ip.len(), loss);

        let mut out = Vec::new();
        if dup_small {
            // 交互小包（<=300B，如 TCP ACK/SYN/64B echo）在丢包时直接冗余发包，
            // 避免等待大块 RS-FEC 校验片导致尾延迟升高；对端 2048-bit 防重放窗口自动零重复交付。
            if let Some(sess) = g.session.as_mut() {
                if let Ok(pkt) = sess.seal_packet(FrameType::DataL3, 0, Some(hop), raw_ip) {
                    let _ = FLAG_REDUNDANT_DUP;
                    let copies = if loss >= 0.08 {
                        4
                    } else if loss >= 0.03 {
                        3
                    } else {
                        2
                    };
                    for _ in 0..copies {
                        out.push(pkt.clone());
                    }
                }
            }
        } else if fec_enabled {
            let mut wrapped = Vec::with_capacity(5 + raw_ip.len());
            wrapped.push(0xff);
            wrapped.push(hop.ttl);
            wrapped.extend_from_slice(&hop.dst.0);
            wrapped.extend_from_slice(raw_ip);
            let shards = g.fec_sender.push_packet(&wrapped);
            if let Some(sess) = g.session.as_mut() {
                for s in shards {
                    if let Ok(pkt) = sess.seal_packet(FrameType::FecShard, 0, Some(hop), &s) {
                        out.push(pkt);
                    }
                }
            }
        } else if let Some(sess) = g.session.as_mut() {
            if let Ok(pkt) = sess.seal_packet(FrameType::DataL3, 0, Some(hop), raw_ip) {
                out.push(pkt);
            }
        }
        (out, path, direct)
    };

    if !pkts_to_send.is_empty() && existing_hop.is_none() {
        st.metrics.tx_l3.fetch_add(1, Ordering::Relaxed);
    }
    for pkt in pkts_to_send {
        let _ = send_bytes_to_peer(st, next_hop_id, path, direct, &pkt).await;
    }
    Ok(())
}

async fn flush_pending_fec(st: &SharedState) {
    let peers: Vec<(NodeId, Arc<Mutex<PeerRuntime>>)> = st
        .peers
        .read()
        .await
        .iter()
        .map(|(&id, p)| (id, Arc::clone(p)))
        .collect();
    for (peer_id, peer_arc) in peers {
        let (pkts, path, direct) = {
            let mut g = peer_arc.lock().await;
            if !g.fec_sender.has_pending() {
                continue;
            }
            let path = g.active_path;
            let direct = g.direct_addr;
            let shards = g.fec_sender.flush_partial();
            let mut out = Vec::with_capacity(shards.len());
            if let Some(sess) = g.session.as_mut() {
                for s in shards {
                    if let Ok(pkt) = sess.seal_packet(FrameType::FecShard, 0, None, &s) {
                        out.push(pkt);
                    }
                }
            }
            (out, path, direct)
        };
        for pkt in pkts {
            let _ = send_bytes_to_peer(st, peer_id, path, direct, &pkt).await;
        }
    }
}

#[cfg(test)]
mod introduced_endpoint_tests {
    use super::*;

    #[test]
    fn introduced_candidate_expiry_replay_and_replacement_keep_attempt_budget() {
        let t = Instant::now();
        let sender = NodeId([1; 32]);
        let other = NodeId([2; 32]);
        let first = "127.0.0.1:10001".parse().unwrap();
        let next = "127.0.0.1:10002".parse().unwrap();
        let mut state = IntroducedEndpointState::default();
        state.offer(first, sender, t);
        assert_eq!(state.claim(t).unwrap().addr, first);
        state.offer(next, other, t + Duration::from_millis(50));
        assert!(state.claim(t + Duration::from_millis(50)).is_none());
        state.offer(first, sender, t + Duration::from_secs(2));
        let old = state.live(t + Duration::from_secs(2)).unwrap();
        assert_eq!(old.addr, first);
        assert_eq!(old.introducer, sender);
        assert_eq!(old.expires_at, t + INTRODUCED_ENDPOINT_TTL);
        let near_expiry = t + INTRODUCED_ENDPOINT_TTL - Duration::from_millis(1);
        assert!(state.claim(near_expiry).is_some());
        let expired = t + INTRODUCED_ENDPOINT_TTL;
        assert!(state.live(expired).is_none());
        state.offer(next, other, expired);
        assert!(state.claim(expired).is_none());
        assert_eq!(
            state
                .claim(expired + INTRODUCED_PROBE_INTERVAL)
                .unwrap()
                .addr,
            next
        );
        state.clear();
        state.offer(first, sender, expired + INTRODUCED_PROBE_INTERVAL);
        assert!(state.claim(expired + INTRODUCED_PROBE_INTERVAL).is_none());
    }

    #[test]
    fn introduced_probe_budget_bounds_sender_and_global_across_targets() {
        let t = Instant::now();
        let mut budget = IntroducedProbeBudget::default();
        for sender in 1u8..=4 {
            for _ in 0..INTRODUCED_SENDER_BUDGET {
                assert!(budget.claim(NodeId([sender; 32]), t));
            }
            assert!(!budget.claim(NodeId([sender; 32]), t));
        }
        assert!(!budget.claim(NodeId([5; 32]), t));
        assert!(!budget.claim(NodeId([5; 32]), t + Duration::from_millis(999)));
        assert!(budget.claim(NodeId([5; 32]), t + Duration::from_secs(1)));
        assert!(budget.claim(NodeId([1; 32]), t + Duration::from_secs(1)));
    }
}
