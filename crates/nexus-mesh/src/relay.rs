//! 单二进制 443 端口复用无状态盲转中继（`nexus-relay`，R403 / F403-3；接入 `nexus-dataplane` R411/R412）。
//!
//! 关键特性：
//! - 同一端口同时监听 UDP（由 [`nexus_dataplane::DataPlaneServerHandle`] 驱动的 `recvmmsg`/`sendmmsg`/GSO/GRO/SO_REUSEPORT 多核高速数据面）
//!   与 TCP/TLS 1.3（按 ALPN 复用 `nexus-mesh-v2/tls` 与 `http/1.1` WSS）；
//! - 支持跨传输协议互转（例如手机经 WSS-443 接入，家庭节点经 Raw UDP 接入，经同一中继端到端互通）；
//! - 中继盲转帧（`b"NR"`，首字节 `0x4E`）与加密 L3/L4 会话帧（首字节 `0x21..=0x29`）在单端口零歧义复用；
//! - 注册报文强制携带 Ed25519 签名与时间戳窗口（`OP_REGISTER_SIGNED`），拒绝未签名抢注；
//! - 保留回环默认隔离（需显式 `--public-listen` 方可绑定非回环地址）、每源令牌桶限速与表项 TTL/LRU 驱逐（#386/#402）。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nexus_dataplane::{
    DataPlaneConfig, DataPlaneEgress, DataPlaneServerHandle, ExternalDatagramAction,
    ExternalDatagramHandler, FibSnapshot, FibStore, UdpOffloadCaps, UdpServerStats,
    EXTERNAL_INLINE_REPLY_MAX,
};
use nexus_mesh_core::types::{NodeId, NodeShortId};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};

use crate::tcp_tls::{accept_tcp_tls, read_length_prefixed, write_length_prefixed};
use crate::tls::{generate_ephemeral_cert, make_server_config, ALPN_HTTP11, ALPN_TLS};
use crate::wss::{accept_wss_upgrade, read_ws_binary_checked, write_ws_binary};

pub const RELAY_MAGIC: [u8; 2] = *b"NR";
pub const OP_REGISTER: u8 = 1;
pub const OP_FORWARD: u8 = 2;
pub const OP_REGISTERED_ACK: u8 = 3;
pub const OP_REGISTER_SIGNED: u8 = 4;

const MAX_PEERS: usize = 64;
const MAX_STREAMS: usize = 64;
const REGISTER_SIGN_DOMAIN: &[u8] = b"nexus/relay-register/v1\0";
/// 签名注册允许的墙上时钟偏差窗口（秒）。
const REGISTER_MAX_SKEW_SECS: u64 = 120;

/// Experimental loopback budget, not a measured public-relay policy.
/// Bound both message processing and bytes; 50 pps would cap normal MTU traffic
/// below 1 Mbps. These limits must be evaluated before any public deployment.
const RELAY_FORWARD_RATE_PER_SEC: f64 = 64_000.0;
const RELAY_FORWARD_BURST_CAPACITY: f64 = 16_000.0;
const RELAY_FORWARD_BYTES_PER_SEC: f64 = 64.0 * 1024.0 * 1024.0;
const RELAY_FORWARD_BYTE_BURST: f64 = RELAY_FORWARD_BYTES_PER_SEC / 4.0;
/// UDP 表项空闲 TTL：超过该时长没有任何活跃包（签名注册刷新或 Forward）
/// 即视为失活并驱逐。取值远大于常见 NAT UDP 映射超时（30-60 秒），保证
/// NAT 后节点在 TTL 内正常续活，公网场景不会表满拒绝新节点。
const PEER_ENTRY_TTL: Duration = Duration::from_secs(300);
/// 视为“活跃 keep-alive”的窗口：last_seen 落在该窗口内的表项在满表驱逐
/// 时受保护（不参与驱逐），防止活跃连接被新注册挤出。
const KEEP_ALIVE_ACTIVE: Duration = Duration::from_secs(60);
/// 老化清扫任务的运行周期。
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// 空闲限速桶的回收 TTL，防止按源限速映射随源数量无限增长。
const RATE_BUCKET_TTL: Duration = Duration::from_secs(300);
/// 多 worker 读优先快速路径刷新 `last_seen` 的最小间隔，避免每个转发包抢占写锁。
const LAST_SEEN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Per admitted UDP socket address, not a cryptographically authenticated
/// packet identity (an address can be spoofed outside the loopback boundary).
struct TokenBucket {
    tokens: f64,
    bytes: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: RELAY_FORWARD_BURST_CAPACITY,
            bytes: RELAY_FORWARD_BYTE_BURST,
            last_refill: now,
        }
    }

    /// 按流逝时间补充令牌并尝试消耗一个；不足则拒绝（丢弃该包）。
    fn try_take(&mut self, now: Instant, packet_bytes: usize) -> bool {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens =
            (self.tokens + elapsed * RELAY_FORWARD_RATE_PER_SEC).min(RELAY_FORWARD_BURST_CAPACITY);
        self.bytes =
            (self.bytes + elapsed * RELAY_FORWARD_BYTES_PER_SEC).min(RELAY_FORWARD_BYTE_BURST);
        if self.tokens >= 1.0 && self.bytes >= packet_bytes as f64 {
            self.tokens -= 1.0;
            self.bytes -= packet_bytes as f64;
            true
        } else {
            false
        }
    }
}

type RateBuckets = Arc<Mutex<HashMap<SocketAddr, TokenBucket>>>;

fn consume_rate_limit(
    table: &HashMap<NodeId, RegisteredEntry>,
    buckets: &RateBuckets,
    src: SocketAddr,
    packet_bytes: usize,
    now: Instant,
) -> bool {
    let mut guard = buckets.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.contains_key(&src) {
        // Remove buckets for sockets no longer registered before allocation.
        // At most MAX_PEERS distinct admitted UDP addresses remain.
        guard.retain(|addr, _| {
            table
                .values()
                .any(|e| e.sink.same_connection(&PeerSink::Udp(*addr)))
        });
        if guard.len() >= MAX_PEERS {
            return false;
        }
    }
    guard
        .entry(src)
        .or_insert_with(|| TokenBucket::new(now))
        .try_take(now, packet_bytes)
}

/// Called under the relay table write lock, after inspecting admitted sources.
#[cfg_attr(not(test), allow(dead_code))]
fn select_udp_forward(
    table: &mut HashMap<NodeId, RegisteredEntry>,
    buckets: &RateBuckets,
    src: SocketAddr,
    dst: NodeId,
    packet_bytes: usize,
    now: Instant,
) -> Option<PeerSink> {
    if !table
        .values()
        .any(|e| e.sink.same_connection(&PeerSink::Udp(src)))
    {
        return None;
    }
    if !consume_rate_limit(table, buckets, src, packet_bytes, now) {
        return None;
    }
    // A Forward carries no source NodeId. All entries sharing this UDP
    // address must have consistent address-level liveness.
    for e in table
        .values_mut()
        .filter(|e| e.sink.same_connection(&PeerSink::Udp(src)))
    {
        e.last_seen = now;
    }
    // A send attempt is not proof of destination liveness. MeshNode
    // maintenance sends signed registration every 25 ticks (1.25s Router /
    // 5s Leaf), even while receive-only; only inbound activity extends TTL.
    table.get(&dst).map(|target| target.sink.clone())
}

fn wall_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn register_signable_bytes(node_id: NodeId, ts_secs: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(REGISTER_SIGN_DOMAIN.len() + 40);
    msg.extend_from_slice(REGISTER_SIGN_DOMAIN);
    msg.extend_from_slice(&node_id.0);
    msg.extend_from_slice(&ts_secs.to_be_bytes());
    msg
}

/// 编码无签名注册包（仅保留解码兼容；服务端默认拒绝无签名注册）。
pub fn encode_register(node_id: NodeId) -> Vec<u8> {
    let mut out = Vec::with_capacity(35);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_REGISTER);
    out.extend_from_slice(&node_id.0);
    out
}

/// 编码带 Ed25519 签名与时间戳的中继注册包（防公开 `NodeId` 抢注与旧包重放）：
/// `b"NR" | OP_REGISTER_SIGNED(4) | node_id(32) | ts_secs(8) | sig(64)`（107 字节）。
pub fn encode_signed_register(node_seed: &[u8; 32], ts_secs: u64) -> Vec<u8> {
    let sk = SigningKey::from_bytes(node_seed);
    let node_id = NodeId(sk.verifying_key().to_bytes());
    let msg = register_signable_bytes(node_id, ts_secs);
    let sig = sk.sign(&msg).to_bytes();
    let mut out = Vec::with_capacity(107);
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_REGISTER_SIGNED);
    out.extend_from_slice(&node_id.0);
    out.extend_from_slice(&ts_secs.to_be_bytes());
    out.extend_from_slice(&sig);
    out
}

/// 使用当前系统时间编码签名注册包。
pub fn encode_signed_register_now(node_seed: &[u8; 32]) -> Vec<u8> {
    encode_signed_register(node_seed, wall_time_secs())
}

/// 校验签名注册包的 Ed25519 签名与时间戳窗口。
pub fn verify_signed_register(
    node_id: NodeId,
    ts_secs: u64,
    sig: &[u8; 64],
    now_secs: u64,
) -> bool {
    if now_secs.abs_diff(ts_secs) > REGISTER_MAX_SKEW_SECS {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(&node_id.0) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    let msg = register_signable_bytes(node_id, ts_secs);
    vk.verify(&msg, &signature).is_ok()
}

/// 编码中继盲转包：`b"NR" | OP_FORWARD(2) | dst_node_id(32) | opaque_payload(...)`。
pub fn encode_forward(dst: NodeId, opaque_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(35 + opaque_payload.len());
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(OP_FORWARD);
    out.extend_from_slice(&dst.0);
    out.extend_from_slice(opaque_payload);
    out
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayPacket<'a> {
    Register(NodeId),
    RegisterSigned {
        node_id: NodeId,
        ts_secs: u64,
        signature: [u8; 64],
    },
    Forward {
        dst: NodeId,
        payload: &'a [u8],
    },
    RegisteredAck,
}

pub fn decode_relay_packet(buf: &[u8]) -> Option<RelayPacket<'_>> {
    if buf.len() < 3 || buf[0..2] != RELAY_MAGIC {
        return None;
    }
    match buf[2] {
        OP_REGISTER if buf.len() == 35 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            Some(RelayPacket::Register(NodeId(id)))
        }
        OP_REGISTER_SIGNED if buf.len() == 107 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&buf[35..43]);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&buf[43..107]);
            Some(RelayPacket::RegisterSigned {
                node_id: NodeId(id),
                ts_secs: u64::from_be_bytes(ts_bytes),
                signature: sig,
            })
        }
        OP_FORWARD if buf.len() > 35 => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&buf[3..35]);
            Some(RelayPacket::Forward {
                dst: NodeId(id),
                payload: &buf[35..],
            })
        }
        OP_REGISTERED_ACK if buf.len() == 3 => Some(RelayPacket::RegisteredAck),
        _ => None,
    }
}

#[derive(Clone)]
struct RegisteredEntry {
    owner_id: u64,
    sink: PeerSink,
    /// 最近一次活跃时刻（注册/续注册/收发 UDP 包），用于 TTL 老化与满表驱逐。
    last_seen: Instant,
}

#[derive(Clone)]
enum PeerSink {
    Udp(SocketAddr),
    Stream(mpsc::Sender<Vec<u8>>),
}

impl PeerSink {
    fn same_connection(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Udp(a), Self::Udp(b)) => a == b,
            (Self::Stream(a), Self::Stream(b)) => a.same_channel(b),
            _ => false,
        }
    }
}

/// 同步读写锁中继表（无任何锁守卫跨越 `.await`，可供 `nexus-dataplane` OS worker 线程直接零阻塞访问）。
type RelayTable = Arc<RwLock<HashMap<NodeId, RegisteredEntry>>>;

fn register_signed_peer(
    table: &mut HashMap<NodeId, RegisteredEntry>,
    id: NodeId,
    owner_id: u64,
    sink: PeerSink,
) -> bool {
    if !table.contains_key(&id) && table.len() >= MAX_PEERS {
        // 表满：优先驱逐最久未活跃的 UDP 表项；有活跃 keep-alive 的表项
        // （KEEP_ALIVE_ACTIVE 窗口内刷新过）以及 TCP 流表项（由连接生命周期
        // 管理回收）均受保护；全部受保护时拒绝新注册。
        let now = Instant::now();
        let victim = table
            .iter()
            .filter(|(_, e)| {
                matches!(e.sink, PeerSink::Udp(_))
                    && now.duration_since(e.last_seen) > KEEP_ALIVE_ACTIVE
            })
            .min_by_key(|(_, e)| e.last_seen)
            .map(|(k, _)| *k);
        let Some(victim) = victim else {
            return false;
        };
        table.remove(&victim);
    }
    // 经 Ed25519 签名认证后的合法节点可平滑覆盖自身旧连接注册。
    table.insert(
        id,
        RegisteredEntry {
            owner_id,
            sink,
            last_seen: Instant::now(),
        },
    );
    true
}

/// A stream can replace its own current registration without evicting a
/// different peer when the table is full. Only remove the old record if its
/// owner and connection still match; never remove a newer owner's record.
fn register_stream_peer(
    table: &mut HashMap<NodeId, RegisteredEntry>,
    old: Option<NodeId>,
    id: NodeId,
    owner_id: u64,
    sink: PeerSink,
) -> bool {
    if let Some(old_id) = old {
        if old_id != id
            && table
                .get(&old_id)
                .is_some_and(|e| e.owner_id == owner_id && e.sink.same_connection(&sink))
        {
            // Removing this owned slot guarantees room for the new registration.
            table.remove(&old_id);
        }
    }
    register_signed_peer(table, id, owner_id, sink)
}

/// [`RelayServer`] 完整配置（接入 `nexus-dataplane` 多核 UDP 内核卸载与持久化 Nonce 水位）。
#[derive(Clone)]
pub struct RelayConfig {
    pub bind_addr: SocketAddr,
    pub sni_names: Vec<String>,
    /// 显式开启非回环监听与客户端接入（`--public-listen`），默认 `false`（回环隔离）。
    pub public_listen: bool,
    /// 强制要求 Ed25519 签名注册（`OP_REGISTER_SIGNED`），默认 `true`；置为 `false` 将 fail-closed 拒绝启动。
    pub require_signed_registration: bool,
    /// `nexus-dataplane` 独立 UDP worker 线程数（`--workers`，默认 `1`，必须 `>= 1`）。
    pub workers: usize,
    /// 启用每 worker `SO_REUSEPORT` 独立内核接收队列（`--reuseport`，默认 `false`）。
    pub reuseport: bool,
    /// 启用 Linux `UDP_SEGMENT` (GSO) 发送聚合卸载（`--gso`，默认 `false`）。
    pub enable_gso: bool,
    /// 启用 Linux `UDP_GRO` 接收聚合卸载（`--gro`，默认 `false`）。
    pub enable_gro: bool,
    /// 可选崩溃/重启安全 Nonce 水位持久化文件（`--nonce-state-file`）。
    pub nonce_state_file: Option<PathBuf>,
    /// 可选加密会话 `FibStore`（与中继同端口复用 L3/L4 数据面转发；默认空表）。
    pub fib_store: Option<Arc<FibStore>>,
    /// 内嵌数据面的本机 `NodeShortId`。
    pub local_short: NodeShortId,
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("bind_addr", &self.bind_addr)
            .field("sni_names", &self.sni_names)
            .field("public_listen", &self.public_listen)
            .field(
                "require_signed_registration",
                &self.require_signed_registration,
            )
            .field("workers", &self.workers)
            .field("reuseport", &self.reuseport)
            .field("enable_gso", &self.enable_gso)
            .field("enable_gro", &self.enable_gro)
            .field("nonce_state_file", &self.nonce_state_file)
            .field("has_fib_store", &self.fib_store.is_some())
            .field("local_short", &self.local_short)
            .finish()
    }
}

impl RelayConfig {
    pub fn loopback(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            sni_names: vec!["nexus.relay".to_string(), "localhost".to_string()],
            public_listen: false,
            require_signed_registration: true,
            workers: 1,
            reuseport: false,
            enable_gso: false,
            enable_gro: false,
            nonce_state_file: None,
            fib_store: None,
            local_short: NodeShortId([0; 3]),
        }
    }

    /// 启动前 fail-closed 参数与安全边界校验。
    pub fn validate(&self) -> io::Result<()> {
        if !self.require_signed_registration {
            let msg = if self.public_listen {
                "public-listen relay requires mandatory Ed25519 signed registration (OP_REGISTER_SIGNED)"
            } else {
                "relay requires mandatory Ed25519 signed registration (OP_REGISTER_SIGNED)"
            };
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
        if !self.bind_addr.ip().is_loopback() && !self.public_listen {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental unauthenticated mesh relay is loopback-only (pass --public-listen to opt into non-loopback binding with signed registration)",
            ));
        }
        if self.workers == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay workers must be >= 1",
            ));
        }
        if self.sni_names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "relay SNI list must not be empty",
            ));
        }
        for name in &self.sni_names {
            crate::wss::validate_wss_sni(name)?;
        }
        Ok(())
    }
}

struct RelayDataplaneHandler {
    table: RelayTable,
    rate_buckets: RateBuckets,
    next_owner: Arc<AtomicU64>,
    public_listen: bool,
}

impl ExternalDatagramHandler for RelayDataplaneHandler {
    fn handle_datagram(&self, src: SocketAddr, frame: &[u8]) -> ExternalDatagramAction {
        // `FrameHeader` 首字节恒为 `0x21..=0x29`，与 `RELAY_MAGIC` (`0x4E, 0x52`) 100% 不相交：
        // 加密会话报文零加锁直通 `DataPlaneWorker::process_in_place`。
        if frame.len() < 2 || frame[0..2] != RELAY_MAGIC {
            return ExternalDatagramAction::PassToSessionWorker;
        }
        if !self.public_listen && !src.ip().is_loopback() {
            return ExternalDatagramAction::Drop;
        }
        match decode_relay_packet(frame) {
            Some(RelayPacket::RegisterSigned {
                node_id,
                ts_secs,
                signature,
            }) => {
                if !verify_signed_register(node_id, ts_secs, &signature, wall_time_secs()) {
                    return ExternalDatagramAction::Drop;
                }
                let owner_id = self.next_owner.fetch_add(1, Ordering::Relaxed);
                let mut tbl = self.table.write().unwrap_or_else(|e| e.into_inner());
                if register_signed_peer(&mut tbl, node_id, owner_id, PeerSink::Udp(src)) {
                    let mut ack = [0u8; EXTERNAL_INLINE_REPLY_MAX];
                    ack[0] = RELAY_MAGIC[0];
                    ack[1] = RELAY_MAGIC[1];
                    ack[2] = OP_REGISTERED_ACK;
                    ExternalDatagramAction::ReplyInline {
                        dst: src,
                        buf: ack,
                        len: 3,
                    }
                } else {
                    ExternalDatagramAction::Drop
                }
            }
            Some(RelayPacket::Forward { dst, payload }) => {
                let now = Instant::now();
                let (target, needs_refresh) = {
                    let tbl = self.table.read().unwrap_or_else(|e| e.into_inner());
                    let mut admitted = false;
                    let mut stale_seen = false;
                    for e in tbl.values() {
                        if e.sink.same_connection(&PeerSink::Udp(src)) {
                            admitted = true;
                            if now.duration_since(e.last_seen) >= LAST_SEEN_REFRESH_INTERVAL {
                                stale_seen = true;
                            }
                        }
                    }
                    if !admitted {
                        return ExternalDatagramAction::Drop;
                    }
                    if !consume_rate_limit(&tbl, &self.rate_buckets, src, frame.len(), now) {
                        return ExternalDatagramAction::Drop;
                    }
                    (tbl.get(&dst).map(|e| e.sink.clone()), stale_seen)
                };

                if needs_refresh {
                    let mut tbl = self.table.write().unwrap_or_else(|e| e.into_inner());
                    for e in tbl
                        .values_mut()
                        .filter(|e| e.sink.same_connection(&PeerSink::Udp(src)))
                    {
                        e.last_seen = now;
                    }
                }

                match target {
                    Some(PeerSink::Udp(dst_addr)) => {
                        if !self.public_listen && !dst_addr.ip().is_loopback() {
                            return ExternalDatagramAction::Drop;
                        }
                        // 零拷贝切片转发：直接走 dataplane worker 的 GSO / sendmmsg 批发送路径。
                        ExternalDatagramAction::ForwardSlice {
                            dst: dst_addr,
                            offset: 35,
                            len: payload.len(),
                        }
                    }
                    Some(PeerSink::Stream(tx)) => {
                        let _ = tx.try_send(payload.to_vec());
                        ExternalDatagramAction::Consumed
                    }
                    None => ExternalDatagramAction::Drop,
                }
            }
            // 拒绝未签名 Register 与非法包，防止任意客户端抢注公开 NodeId。
            _ => ExternalDatagramAction::Drop,
        }
    }
}

/// 443 复用中继服务器（UDP 侧由 `nexus-dataplane` 多核数据面驱动，TCP/TLS+WSS 侧由 Tokio 驱动）。
pub struct RelayServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    public_listen: bool,
    worker_count: usize,
    dataplane: Option<DataPlaneServerHandle>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    sweep_task: Option<tokio::task::JoinHandle<()>>,
}

impl RelayServer {
    /// 仅启动回环地址的中继，允许 `:0` 自动选择本机端口。
    /// 注册需要 Ed25519 签名，且表项/并发连接均有上限。
    pub async fn start(bind_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_sni(bind_addr, &["nexus.relay", "localhost"]).await
    }

    /// 启动 443 复用中继并指定自签名 TLS 证书 SAN/SNI 列表（用于公网抗封锁前 SNI 伪装配置）。
    pub async fn start_with_sni(bind_addr: SocketAddr, sni_names: &[&str]) -> io::Result<Self> {
        let mut cfg = RelayConfig::loopback(bind_addr);
        cfg.sni_names = sni_names.iter().map(|s| (*s).to_string()).collect();
        Self::start_with_config(cfg).await
    }

    /// 按完整 [`RelayConfig`] 启动 443 复用中继，将 UDP 转发路径接入 [`DataPlaneServerHandle`]。
    pub async fn start_with_config(config: RelayConfig) -> io::Result<Self> {
        config.validate()?;

        let tcp_listener = TcpListener::bind(config.bind_addr).await?;
        let actual_addr = tcp_listener.local_addr()?;

        let sni_refs: Vec<&str> = config.sni_names.iter().map(String::as_str).collect();
        let (certs, key) = generate_ephemeral_cert(&sni_refs).map_err(io::Error::other)?;
        let tls_cfg = make_server_config(certs, key, vec![ALPN_TLS.to_vec(), ALPN_HTTP11.to_vec()])
            .map_err(io::Error::other)?;

        let table: RelayTable = Arc::new(RwLock::new(HashMap::new()));
        let rate_buckets: RateBuckets = Arc::new(Mutex::new(HashMap::new()));
        let next_owner = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let handler = Arc::new(RelayDataplaneHandler {
            table: Arc::clone(&table),
            rate_buckets: Arc::clone(&rate_buckets),
            next_owner: Arc::clone(&next_owner),
            public_listen: config.public_listen,
        });
        let fib_store = config
            .fib_store
            .unwrap_or_else(|| Arc::new(FibStore::new(FibSnapshot::default())));

        // 绑定与 TCP 相同的精确端口号（单端口 443 复用），由 nexus-dataplane 驱动批收发与 GSO/GRO。
        let dp_cfg = DataPlaneConfig {
            bind_addr: actual_addr,
            local_short: config.local_short,
            workers: config.workers,
            slab_slots: 64,
            slot_bytes: 65_536,
            reuseport: config.reuseport,
            enable_gso: config.enable_gso,
            enable_gro: config.enable_gro,
            allow_non_loopback: config.public_listen,
            nonce_state_file: config.nonce_state_file,
        };
        let dataplane =
            DataPlaneServerHandle::start_with_external_handler(dp_cfg, fib_store, handler)?;
        let udp_addr = dataplane.local_addr();
        let worker_count = dataplane.worker_count();
        let egress = dataplane.egress();
        let public_listen = config.public_listen;

        // TCP/TLS + WSS ALPN 复用接收任务
        let accept_task = {
            let tbl = Arc::clone(&table);
            let owner_seq = Arc::clone(&next_owner);
            let mut rx = shutdown_rx.clone();
            let permits = Arc::new(Semaphore::new(MAX_STREAMS));
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = tcp_listener.accept() => {
                            let Ok((tcp, peer)) = res else { continue };
                            if !public_listen && !peer.ip().is_loopback() { continue; }
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue };
                            let tls_cfg = Arc::clone(&tls_cfg);
                            let tbl = Arc::clone(&tbl);
                            let egress = egress.clone();
                            let stream_shutdown = rx.clone();
                            let owner_id = owner_seq.fetch_add(1, Ordering::Relaxed);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let Ok(mut tls) = accept_tcp_tls(tcp, tls_cfg).await else { return };
                                let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
                                let is_wss = alpn.as_deref() == Some(ALPN_HTTP11);
                                if is_wss && accept_wss_upgrade(&mut tls).await.is_err() {
                                    return;
                                }
                                serve_stream_peer(tls, is_wss, tbl, egress, owner_id, stream_shutdown).await;
                            });
                        }
                    }
                }
            })
        };

        // UDP 表项 TTL 老化任务：周期性驱逐失活的 UDP 表项并回收空闲限速桶。
        // TCP 流表项由连接断开时清理，不在此驱逐。
        let sweep_task = {
            let tbl = Arc::clone(&table);
            let buckets = Arc::clone(&rate_buckets);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(PEER_SWEEP_INTERVAL);
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        _ = interval.tick() => {
                            let now = Instant::now();
                            sweep_expired_peers(&mut tbl.write().unwrap_or_else(|e| e.into_inner()), now);
                            buckets
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .retain(|_, b| now.duration_since(b.last_refill) < RATE_BUCKET_TTL);
                        }
                    }
                }
            })
        };

        Ok(Self {
            udp_addr,
            tcp_addr: actual_addr,
            public_listen,
            worker_count,
            dataplane: Some(dataplane),
            shutdown_tx: Some(shutdown_tx),
            accept_task: Some(accept_task),
            sweep_task: Some(sweep_task),
        })
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn offload_caps(&self) -> UdpOffloadCaps {
        self.dataplane
            .as_ref()
            .map_or_else(UdpOffloadCaps::default, DataPlaneServerHandle::offload_caps)
    }

    pub fn dataplane_stats(&self) -> UdpServerStats {
        self.dataplane
            .as_ref()
            .map_or_else(UdpServerStats::default, DataPlaneServerHandle::stats)
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn is_public_listen(&self) -> bool {
        self.public_listen
    }

    pub fn dataplane_handle(&self) -> Option<&DataPlaneServerHandle> {
        self.dataplane.as_ref()
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.accept_task.take() {
            h.abort();
        }
        if let Some(h) = self.sweep_task.take() {
            h.abort();
        }
        if let Some(mut dp) = self.dataplane.take() {
            dp.shutdown();
        }
    }

    /// 异步等待 TCP 监听任务、TTL 清扫任务与 UDP 数据面全部退出，确保端口立即释放。
    pub async fn shutdown_async(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.accept_task.take() {
            let _ = h.await;
        }
        if let Some(h) = self.sweep_task.take() {
            let _ = h.await;
        }
        if let Some(mut dp) = self.dataplane.take() {
            dp.shutdown();
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 驱逐超过 TTL 无活跃的 UDP 表项（TCP 流表项由连接生命周期管理）。
fn sweep_expired_peers(table: &mut HashMap<NodeId, RegisteredEntry>, now: Instant) {
    table.retain(|_, e| match e.sink {
        PeerSink::Stream(_) => true,
        PeerSink::Udp(_) => now.duration_since(e.last_seen) < PEER_ENTRY_TTL,
    });
}

fn dispatch_to_sink(egress: &DataPlaneEgress, sink: PeerSink, opaque_payload: &[u8]) {
    match sink {
        PeerSink::Udp(addr) => {
            let _ = egress.send_to(opaque_payload, addr);
        }
        PeerSink::Stream(tx) => {
            let _ = tx.try_send(opaque_payload.to_vec());
        }
    }
}

async fn serve_stream_peer(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    is_wss: bool,
    table: RelayTable,
    egress: DataPlaneEgress,
    owner_id: u64,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let mut registered: Option<NodeId> = None;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            maybe_out = rx.recv() => {
                let Some(payload) = maybe_out else { break };
                let res = if is_wss {
                    write_ws_binary(&mut stream, &payload, false).await
                } else {
                    write_length_prefixed(&mut stream, &payload).await
                };
                if res.is_err() {
                    break;
                }
            }
            maybe_in = async {
                if is_wss {
                    read_ws_binary_checked(&mut stream, Some(true)).await
                } else {
                    read_length_prefixed(&mut stream).await
                }
            } => {
                let Ok(frame) = maybe_in else { break };
                match decode_relay_packet(&frame) {
                    Some(RelayPacket::RegisterSigned { node_id, ts_secs, signature }) => {
                        if verify_signed_register(node_id, ts_secs, &signature, wall_time_secs()) {
                            let ok = {
                                let mut tbl = table.write().unwrap_or_else(|e| e.into_inner());
                                register_stream_peer(
                                    &mut tbl,
                                    registered,
                                    node_id,
                                    owner_id,
                                    PeerSink::Stream(tx.clone()),
                                )
                            };
                            if !ok {
                                break;
                            }
                            registered = Some(node_id);
                            let ack = [RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK];
                            let res = if is_wss {
                                write_ws_binary(&mut stream, &ack, false).await
                            } else {
                                write_length_prefixed(&mut stream, &ack).await
                            };
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                    Some(RelayPacket::Forward { dst, payload }) => {
                        let sink = {
                            let guard = table.read().unwrap_or_else(|e| e.into_inner());
                            if !registered.is_some_and(|id| {
                                guard
                                    .get(&id)
                                    .is_some_and(|e| e.owner_id == owner_id && e.sink.same_connection(&PeerSink::Stream(tx.clone())))
                            }) {
                                continue;
                            }
                            guard.get(&dst).map(|e| e.sink.clone())
                        };
                        if let Some(target) = sink {
                            dispatch_to_sink(&egress, target, payload);
                        }
                    }
                    // 拒绝未签名 Register，防止抢注公开 NodeId。
                    _ => {}
                }
            }
        }
    }

    // 仅删除仍属于本连接的表项，防止旧连接断开误删新连接注册。
    if let Some(id) = registered {
        let mut tbl = table.write().unwrap_or_else(|e| e.into_inner());
        if tbl.get(&id).is_some_and(|e| e.owner_id == owner_id) {
            tbl.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // covers: R403 F403-3
    // covers: R411 F411-1
    // covers: R412 F412-1, F412-2

    #[tokio::test]
    async fn experimental_relay_rejects_non_loopback_before_bind() {
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
            let result = RelayServer::start(addr.parse().unwrap()).await;
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        }
    }

    #[test]
    fn signed_registration_is_bounded_and_owner_checked() {
        let mut table = HashMap::new();
        let id = NodeId([1; 32]);
        let addr = "127.0.0.1:1234".parse().unwrap();
        let other = "127.0.0.1:1235".parse().unwrap();
        assert!(register_signed_peer(&mut table, id, 1, PeerSink::Udp(addr)));
        assert!(register_signed_peer(
            &mut table,
            id,
            2,
            PeerSink::Udp(other)
        ));
        assert_eq!(table[&id].owner_id, 2);
        for i in 1..MAX_PEERS {
            let mut bytes = [0; 32];
            bytes[0] = i as u8;
            let address = SocketAddr::from(([127, 0, 0, 1], 2000 + i as u16));
            assert!(register_signed_peer(
                &mut table,
                NodeId(bytes),
                (i + 10) as u64,
                PeerSink::Udp(address)
            ));
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert!(!register_signed_peer(
            &mut table,
            NodeId([0; 32]),
            999,
            PeerSink::Udp(other)
        ));
    }

    #[test]
    fn token_bucket_triggers_and_recovers() {
        let now = Instant::now();
        let mut b = TokenBucket::new(now);
        // 容量内的突发包全部放行。
        for _ in 0..RELAY_FORWARD_BURST_CAPACITY as u32 {
            assert!(b.try_take(now, 64));
        }
        // 超出容量立即触发限速。
        assert!(!b.try_take(now, 64));
        // Refill at least one packet but fewer than two.
        let later = now + Duration::from_micros(20);
        assert!(b.try_take(later, 64));
        assert!(!b.try_take(later, 64));

        let mut b = TokenBucket::new(now);
        // A 2 MiB normal MTU burst comfortably fits the experimental cap.
        for _ in 0..2048 {
            assert!(b.try_take(now, 1024));
        }
        let mut b = TokenBucket::new(now);
        for _ in 0..(RELAY_FORWARD_BYTE_BURST as usize / 65536) {
            assert!(b.try_take(now, 65536));
        }
        assert!(!b.try_take(now, 65536));
        assert!(b.try_take(now + Duration::from_millis(1), 65536));
    }

    #[test]
    fn admitted_socket_buckets_are_bounded_and_shared_addresses_refresh() {
        let now = Instant::now();
        let mut table = HashMap::new();
        let buckets: RateBuckets = Arc::new(Mutex::new(HashMap::new()));
        let dst = NodeId([1; 32]);
        let dst_addr = "127.0.0.1:1000".parse().unwrap();
        assert!(register_signed_peer(
            &mut table,
            dst,
            1,
            PeerSink::Udp(dst_addr)
        ));
        for port in 2000..3000 {
            let src = SocketAddr::from(([127, 0, 0, 1], port));
            assert!(select_udp_forward(&mut table, &buckets, src, dst, 64, now).is_none());
        }
        assert!(buckets.lock().unwrap().is_empty());
        let src = "127.0.0.1:5000".parse().unwrap();
        let ids = [NodeId([2; 32]), NodeId([3; 32])];
        for id in ids {
            assert!(register_signed_peer(&mut table, id, 2, PeerSink::Udp(src)));
        }
        for e in table.values_mut() {
            e.last_seen = now - Duration::from_secs(1);
        }
        assert!(select_udp_forward(&mut table, &buckets, src, dst, 1024, now).is_some());
        for id in ids {
            assert_eq!(table[&id].last_seen, now);
        }
        assert_eq!(table[&dst].last_seen, now - Duration::from_secs(1));
        // Outbound traffic alone must not keep a dead destination registered.
        table.get_mut(&dst).unwrap().last_seen = now - PEER_ENTRY_TTL;
        assert!(select_udp_forward(&mut table, &buckets, src, dst, 1024, now).is_some());
        sweep_expired_peers(&mut table, now);
        assert!(!table.contains_key(&dst));
        assert!(register_signed_peer(
            &mut table,
            dst,
            1,
            PeerSink::Udp(dst_addr)
        ));
        for port in 6000..7000 {
            let src = SocketAddr::from(([127, 0, 0, 1], port));
            assert!(register_signed_peer(
                &mut table,
                ids[0],
                4,
                PeerSink::Udp(src)
            ));
            assert!(select_udp_forward(&mut table, &buckets, src, dst, 1024, now).is_some());
            assert!(buckets.lock().unwrap().len() <= MAX_PEERS);
        }
    }

    /// 构造流式 sink 用于表项测试（接收端立即释放不影响表项字段语义）。
    fn stream_sink() -> PeerSink {
        let (tx, _rx) = mpsc::channel::<Vec<u8>>(1);
        PeerSink::Stream(tx)
    }

    #[test]
    fn stream_replaces_own_slot_at_capacity_without_eviction() {
        let mut table = HashMap::new();
        let old = NodeId([1; 32]);
        let new = NodeId([2; 32]);
        let stream = stream_sink();
        assert!(register_stream_peer(
            &mut table,
            None,
            old,
            1,
            stream.clone()
        ));
        for i in 0..MAX_PEERS - 1 {
            let mut bytes = [0; 32];
            bytes[0] = i as u8;
            assert!(register_signed_peer(
                &mut table,
                NodeId(bytes),
                i as u64 + 2,
                PeerSink::Udp(SocketAddr::from(([127, 0, 0, 1], 9000 + i as u16))),
            ));
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert!(register_stream_peer(&mut table, Some(old), new, 1, stream));
        assert!(!table.contains_key(&old));
        assert_eq!(table.len(), MAX_PEERS);
        assert_eq!(table[&new].owner_id, 1);
        // An older stream cannot clear the new owner's slot.
        let stranger = stream_sink();
        assert!(!register_stream_peer(
            &mut table,
            Some(new),
            NodeId([3; 32]),
            999,
            stranger
        ));
        assert_eq!(table[&new].owner_id, 1);
    }

    #[test]
    fn sweep_expires_idle_udp_entries_only() {
        let now = Instant::now();
        let mut table = HashMap::new();
        let old_udp = NodeId([1; 32]);
        let fresh_udp = NodeId([2; 32]);
        let stream_peer = NodeId([3; 32]);
        table.insert(
            old_udp,
            RegisteredEntry {
                owner_id: 1,
                sink: PeerSink::Udp("127.0.0.1:1000".parse().unwrap()),
                last_seen: now - PEER_ENTRY_TTL - Duration::from_secs(1),
            },
        );
        table.insert(
            fresh_udp,
            RegisteredEntry {
                owner_id: 2,
                sink: PeerSink::Udp("127.0.0.1:1001".parse().unwrap()),
                last_seen: now,
            },
        );
        table.insert(
            stream_peer,
            RegisteredEntry {
                owner_id: 3,
                sink: stream_sink(),
                last_seen: now - PEER_ENTRY_TTL - Duration::from_secs(1),
            },
        );
        sweep_expired_peers(&mut table, now);
        // 失活 UDP 表项被驱逐，活跃 UDP 与流表项保留。
        assert!(!table.contains_key(&old_udp));
        assert!(table.contains_key(&fresh_udp));
        assert!(table.contains_key(&stream_peer));
    }

    #[test]
    fn full_table_evicts_stalest_udp_entry_and_protects_active_ones() {
        let mut table = HashMap::new();
        let stale = NodeId([9; 32]);
        // 先放入一个最久未活跃的 UDP 表项。
        assert!(register_signed_peer(
            &mut table,
            stale,
            1,
            PeerSink::Udp("127.0.0.1:3000".parse().unwrap()),
        ));
        // 回填其 last_seen 到活跃窗口之外。
        table.get_mut(&stale).unwrap().last_seen =
            Instant::now() - KEEP_ALIVE_ACTIVE - Duration::from_secs(1);
        for i in 1..MAX_PEERS {
            let mut bytes = [0; 32];
            bytes[0] = i as u8;
            assert!(register_signed_peer(
                &mut table,
                NodeId(bytes),
                (i + 10) as u64,
                PeerSink::Udp(SocketAddr::from(([127, 0, 0, 1], 4000 + i as u16))),
            ));
        }
        assert_eq!(table.len(), MAX_PEERS);
        // 新注册驱逐最久未活跃的表项。
        assert!(register_signed_peer(
            &mut table,
            NodeId([7; 32]),
            777,
            PeerSink::Udp("127.0.0.1:5000".parse().unwrap()),
        ));
        assert!(!table.contains_key(&stale));
        assert!(table.contains_key(&NodeId([7; 32])));

        // 全部表项都有活跃 keep-alive 时拒绝新注册，不驱逐。
        for e in table.values_mut() {
            e.last_seen = Instant::now();
        }
        assert!(!register_signed_peer(
            &mut table,
            NodeId([8; 32]),
            888,
            PeerSink::Udp("127.0.0.1:5001".parse().unwrap()),
        ));
        assert!(!table.contains_key(&NodeId([8; 32])));
        assert_eq!(table.len(), MAX_PEERS);
    }

    #[test]
    fn rate_buckets_pruned_after_idle_ttl() {
        let now = Instant::now();
        let mut buckets: HashMap<SocketAddr, TokenBucket> = HashMap::new();
        buckets.insert("127.0.0.1:6000".parse().unwrap(), TokenBucket::new(now));
        buckets.insert("127.0.0.1:6001".parse().unwrap(), TokenBucket::new(now));
        buckets
            .get_mut(&"127.0.0.1:6001".parse().unwrap())
            .unwrap()
            .last_refill = now - RATE_BUCKET_TTL - Duration::from_secs(1);
        buckets.retain(|_, b| now.duration_since(b.last_refill) < RATE_BUCKET_TTL);
        assert_eq!(buckets.len(), 1);
        assert!(buckets.contains_key(&"127.0.0.1:6000".parse().unwrap()));
    }

    #[tokio::test]
    async fn public_listen_fails_closed_without_signed_registration() {
        let mut cfg = RelayConfig::loopback("0.0.0.0:0".parse().unwrap());
        cfg.public_listen = true;
        cfg.require_signed_registration = false;
        assert_eq!(
            RelayServer::start_with_config(cfg)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );

        let mut cfg2 = RelayConfig::loopback("127.0.0.1:0".parse().unwrap());
        cfg2.require_signed_registration = false;
        assert_eq!(
            RelayServer::start_with_config(cfg2)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );

        let cfg3 = RelayConfig::loopback("0.0.0.0:0".parse().unwrap());
        assert_eq!(
            RelayServer::start_with_config(cfg3)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );

        let mut cfg4 = RelayConfig::loopback("127.0.0.1:0".parse().unwrap());
        cfg4.workers = 0;
        assert_eq!(
            RelayServer::start_with_config(cfg4)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    #[tokio::test]
    async fn public_listen_enforces_signed_registration_on_wire() {
        let mut cfg = RelayConfig::loopback("127.0.0.1:0".parse().unwrap());
        cfg.public_listen = true;
        cfg.require_signed_registration = true;
        cfg.workers = 2;
        cfg.reuseport = true;
        let mut relay = RelayServer::start_with_config(cfg).await.unwrap();
        assert!(relay.is_public_listen());

        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        let seed = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let node_id = NodeId(sk.verifying_key().to_bytes());

        // Unsigned OP_REGISTER -> dropped (no ACK)
        sock.send_to(&encode_register(node_id), relay.udp_addr())
            .unwrap();
        let mut buf = [0u8; 64];
        assert!(sock.recv_from(&mut buf).is_err());

        // Tampered OP_REGISTER_SIGNED -> dropped
        let mut tampered = encode_signed_register_now(&seed);
        tampered[100] ^= 0xff;
        sock.send_to(&tampered, relay.udp_addr()).unwrap();
        assert!(sock.recv_from(&mut buf).is_err());

        // Valid OP_REGISTER_SIGNED -> receives OP_REGISTERED_ACK
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send_to(&encode_signed_register_now(&seed), relay.udp_addr())
            .unwrap();
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(from, relay.udp_addr());
        assert_eq!(
            &buf[..n],
            &[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK]
        );
        relay.shutdown();
    }

    #[tokio::test]
    async fn multi_worker_dataplane_relay_forwards_udp_burst_and_cohosts_nonce_guard() {
        let dir = tempfile::tempdir().unwrap();
        let nonce_path = dir.path().join("relay_nonce.state");

        let mut cfg = RelayConfig::loopback("127.0.0.1:0".parse().unwrap());
        cfg.workers = 4;
        cfg.reuseport = true;
        cfg.enable_gso = true;
        cfg.enable_gro = true;
        cfg.nonce_state_file = Some(nonce_path.clone());

        let mut relay = RelayServer::start_with_config(cfg.clone()).await.unwrap();
        assert_eq!(relay.worker_count(), 4);
        assert_eq!(relay.udp_addr().port(), relay.tcp_addr().port());
        assert!(nonce_path.exists());
        let first_floor = relay.dataplane_handle().unwrap().nonce_floor();

        let caps = relay.offload_caps();
        assert_eq!(caps.batch_mmsg, cfg!(target_os = "linux"));
        if cfg!(target_os = "linux") {
            assert!(caps.reuseport_enabled);
            if caps.udp_gso_supported {
                assert!(caps.udp_gso_send_enabled);
            }
        }

        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];
        let id_b = NodeId(SigningKey::from_bytes(&seed_b).verifying_key().to_bytes());

        let sock_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_a
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        sock_b
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let mut buf = [0u8; 256];
        sock_a
            .send_to(&encode_signed_register_now(&seed_a), relay.udp_addr())
            .unwrap();
        let (na, _) = sock_a.recv_from(&mut buf).unwrap();
        assert_eq!(
            &buf[..na],
            &[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK]
        );

        sock_b
            .send_to(&encode_signed_register_now(&seed_b), relay.udp_addr())
            .unwrap();
        let (nb, _) = sock_b.recv_from(&mut buf).unwrap();
        assert_eq!(
            &buf[..nb],
            &[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK]
        );

        // Burst 64 uniform OP_FORWARD frames A -> B across 4 dataplane workers + GSO
        for seq in 0..64u32 {
            let payload = format!("relay-burst-{seq:04}-uniform");
            let pkt = encode_forward(id_b, payload.as_bytes());
            sock_a.send_to(&pkt, relay.udp_addr()).unwrap();
        }
        let mut received = std::collections::HashSet::new();
        for _ in 0..64 {
            let (n, from) = sock_b.recv_from(&mut buf).unwrap();
            assert_eq!(from, relay.udp_addr());
            received.insert(String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        assert_eq!(received.len(), 64);
        assert!(relay.dataplane_stats().forwarded >= 64);
        let bound_addr = relay.tcp_addr();
        relay.shutdown_async().await;

        // Clean shutdown releases the port immediately AND restart strictly advances nonce floor!
        cfg.bind_addr = bound_addr;
        let mut relay2 = RelayServer::start_with_config(cfg.clone()).await.unwrap();
        assert!(relay2.dataplane_handle().unwrap().nonce_floor() > first_floor);
        relay2.shutdown_async().await;

        // Corrupted nonce state file MUST fail closed before bind!
        std::fs::write(&nonce_path, b"corrupted").unwrap();
        cfg.bind_addr = "127.0.0.1:0".parse().unwrap();
        assert_eq!(
            RelayServer::start_with_config(cfg)
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }
}
