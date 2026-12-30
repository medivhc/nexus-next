//! 多核零拷贝风格 UDP 转发服务（R411–R412，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! - 每个 worker 线程预分配独立 [`SlabPool`] 与 [`DataPlaneWorker`]，稳态热路径 0 heap allocs/pkt；
//! - 跨 worker 强制共享 [`ShardedReplayState`]，配合每会话 `AtomicU64` TX 计数器与可选
//!   [`RestartSafeNonceGuard`] 持久化水位守卫（#388）；
//! - 原生不可靠 UDP Datagram 转发（`F412-2`），彻底消除可靠流队头阻塞；
//! - Linux 稳态收发路径已实现（#387）：
//!   - `SO_REUSEPORT` 独立接收队列（可选，原子全组回退）；
//!   - `recvmmsg` / `sendmmsg` 批量系统调用（[`UDP_BATCH_SIZE`]）；
//!   - `UDP_SEGMENT` (GSO) 同目的批量聚合发送（预分配 1 槽 `MultiHeaders` 零堆分配 + 失败自动回退 `sendmmsg` 零丢包）；
//!   - `UDP_GRO` 聚合接收拆分（预分配 `cmsg` 缓冲零堆分配 + 机会性非阻塞排空喂给 GSO 发送）；
//! - [`UdpOffloadCaps`] 诚实区分内核探测结果（`*_supported`）与运行期实际生效状态（`*_enabled`）；
//! - 默认仅允许回环监听与回环转发，需显式设置 `DataPlaneConfig.allow_non_loopback = true` 方可绑定非回环地址。

use std::collections::HashSet;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nexus_mesh_core::types::NodeShortId;

use crate::fib::{FibSnapshot, FibStore};
use crate::nonce_guard::RestartSafeNonceGuard;
use crate::slab::{SlabPool, DEFAULT_SLOT_BYTES};
use crate::worker::{DataPlaneWorker, ForwardResult, ShardedReplayState};

const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Linux `recvmmsg` / `sendmmsg` 单次批量系统调用最大包数（稳态零堆分配）。
pub const UDP_BATCH_SIZE: usize = 32;
/// Linux `UDP_SEGMENT` 单次 GSO 超级报文最大分段数（内核 `UDP_MAX_SEGMENTS`）。
pub const UDP_GSO_MAX_SEGMENTS: usize = 64;
/// Linux `UDP_SEGMENT` 单次 GSO 超级报文安全总载荷上限（严格低于 IPv4 65,507B / IPv6 65,527B 上限）。
pub const UDP_GSO_MAX_PAYLOAD_BYTES: usize = 65_400;
/// 外部零分配数据报处理器可内联回复的最大字节数（例如 `nexus-relay` 3 字节 `OP_REGISTERED_ACK`）。
pub const EXTERNAL_INLINE_REPLY_MAX: usize = 64;

#[cfg(target_os = "linux")]
const WORKER_MAX_TX_QUEUE: usize = 64;
#[cfg(target_os = "linux")]
const GRO_RX_BUF_BYTES: usize = 65_536;

/// 生产级数据面配置（默认安全回环，显式开启 `SO_REUSEPORT` / GSO / GRO / 非回环）。
#[derive(Debug, Clone)]
pub struct DataPlaneConfig {
    pub bind_addr: SocketAddr,
    pub local_short: NodeShortId,
    /// 独立 OS 数据面 worker 线程数（>= 1）。
    pub workers: usize,
    /// 每 worker 预分配 Slab 槽位数。
    pub slab_slots: usize,
    /// 单 Slab 槽位字节容量（默认 [`DEFAULT_SLOT_BYTES`] = 2048；`nexus-relay` 可设为 65536）。
    pub slot_bytes: usize,
    /// 是否启用 `SO_REUSEPORT` 独立每 worker 内核队列（失败时整组原子回退）。
    pub reuseport: bool,
    /// 是否启用 Linux `UDP_SEGMENT` (GSO) 发送聚合卸载（异常时自动回退 `sendmmsg` 且不丢包）。
    pub enable_gso: bool,
    /// 是否启用 Linux `UDP_GRO` 接收聚合拆分卸载。
    pub enable_gro: bool,
    /// 默认 `false`（仅允许回环监听与转发）；置为 `true` 需调用方承担上层鉴权与限流责任。
    pub allow_non_loopback: bool,
    /// 可选崩溃/重启安全的持久化 Nonce 水位文件路径（文件损坏时 fail-closed 拒绝启动）。
    pub nonce_state_file: Option<PathBuf>,
}

impl DataPlaneConfig {
    /// 构造默认安全的回环配置（1 worker、独占端口、GSO/GRO 默认关闭、禁止非回环）。
    pub fn loopback(bind_addr: SocketAddr, local_short: NodeShortId) -> Self {
        Self {
            bind_addr,
            local_short,
            workers: 1,
            slab_slots: 64,
            slot_bytes: DEFAULT_SLOT_BYTES,
            reuseport: false,
            enable_gso: false,
            enable_gro: false,
            allow_non_loopback: false,
            nonce_state_file: None,
        }
    }
}

/// 外部数据报处理器返回动作（零堆分配，供 `nexus-relay` 在单端口上与加密会话无缝复用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalDatagramAction {
    /// 非外部协议帧，交给加密会话 [`DataPlaneWorker::process_in_place`] 处理。
    PassToSessionWorker,
    /// 将当前收包缓冲切片 `frame[offset..offset + len]` 转发给 `dst`（直入批发送/GSO 路径，零堆分配）。
    ForwardSlice {
        dst: SocketAddr,
        offset: usize,
        len: usize,
    },
    /// 向 `dst` 发送小尺寸内联回复（如 3 字节 `OP_REGISTERED_ACK`，零堆分配）。
    ReplyInline {
        dst: SocketAddr,
        buf: [u8; EXTERNAL_INLINE_REPLY_MAX],
        len: usize,
    },
    /// 外部已处理完毕（例如 UDP -> TCP/TLS/WSS 跨协议桥接），无需 UDP 回发。
    Consumed,
    /// 丢弃报文（未认证 / 限速 / 非法报文）。
    Drop,
}

/// 同步零分配数据报扩展钩子（在数据面 OS worker 线程上执行，禁止阻塞异步运行时）。
pub trait ExternalDatagramHandler: Send + Sync + 'static {
    fn handle_datagram(&self, src: SocketAddr, frame: &[u8]) -> ExternalDatagramAction;
}

/// 绑定在服务端精确 `local_addr` 上的轻量线程安全 UDP 发送句柄（供 `nexus-relay` 跨协议 Stream -> UDP 回写）。
#[derive(Clone)]
pub struct DataPlaneEgress {
    socket: Arc<UdpSocket>,
    allow_non_loopback: bool,
    forwarded: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl DataPlaneEgress {
    pub fn send_to(&self, payload: &[u8], dst: SocketAddr) -> io::Result<usize> {
        if !self.allow_non_loopback && !dst.ip().is_loopback() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dataplane egress restricted to loopback",
            ));
        }
        match self.socket.send_to(payload, dst) {
            Ok(n) => {
                self.forwarded.fetch_add(1, Ordering::Relaxed);
                Ok(n)
            }
            Err(e) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// 数据面内核卸载能力快照（纯安全 Rust 探测，非 Linux 平台自动降级为 `false`）。
///
/// 语义区分：`*_supported` 为 `getsockopt` 探测到的内核能力；
/// `*_enabled` 仅在配置开启、内核支持、套接字设置成功且运行期未触发回退时为 `true`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpOffloadCaps {
    /// 是否启用了 Linux `recvmmsg` / `sendmmsg` 批量收发路径。
    pub batch_mmsg: bool,
    /// 内核套接字是否支持 `UDP_SEGMENT` (GSO)（探测结果）。
    pub udp_gso_supported: bool,
    /// 内核套接字是否支持 `UDP_GRO`（探测结果）。
    pub udp_gro_supported: bool,
    /// GSO（`UDP_SEGMENT`）批量发送路径当前是否实际生效（运行期回退后实时变为 `false`）。
    pub udp_gso_send_enabled: bool,
    /// GRO（`UDP_GRO`）聚合接收路径当前是否已在全部 worker 套接字实际生效。
    pub udp_gro_recv_enabled: bool,
    /// 是否为每个 worker 启用了 `SO_REUSEPORT` 独立接收队列。
    pub reuseport_enabled: bool,
}

#[cfg(target_os = "linux")]
fn probe_kernel_gso_gro(sock: &UdpSocket) -> (bool, bool) {
    use nix::sys::socket::{getsockopt, sockopt};
    let gso = getsockopt(sock, sockopt::UdpGsoSegment).is_ok();
    let gro = getsockopt(sock, sockopt::UdpGroSegment).is_ok();
    (gso, gro)
}

#[cfg(not(target_os = "linux"))]
fn probe_kernel_gso_gro(_sock: &UdpSocket) -> (bool, bool) {
    (false, false)
}

#[cfg(target_os = "linux")]
fn configure_udp_gro_sockets(sockets: &[UdpSocket], enable: bool) -> bool {
    use nix::sys::socket::{setsockopt, sockopt};
    if !enable {
        return false;
    }
    let mut enabled_count = 0usize;
    for sock in sockets {
        if setsockopt(sock, sockopt::UdpGroSegment, &true).is_ok() {
            enabled_count += 1;
        } else {
            for s in &sockets[..enabled_count] {
                let _ = setsockopt(s, sockopt::UdpGroSegment, &false);
            }
            return false;
        }
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn configure_udp_gro_sockets(_sockets: &[UdpSocket], _enable: bool) -> bool {
    false
}

/// 跨平台纯函数：规划单个 `UDP_SEGMENT` GSO 发送批次，严格维持每目的 peer FIFO 顺序。
///
/// 返回 `Some((run_count, seg_len, total_bytes))`，并将本批次下标写入 `out_indices[..run_count]`。
pub(crate) fn plan_gso_run<P: PartialEq>(
    peers: &[P],
    lens: &[usize],
    consumed: &mut [bool],
    out_indices: &mut [usize],
) -> Option<(usize, usize, usize)> {
    let n = peers.len().min(lens.len()).min(consumed.len());
    let start = (0..n).find(|&i| !consumed[i])?;
    let peer = &peers[start];
    let seg_len = lens[start];
    consumed[start] = true;
    out_indices[0] = start;
    let mut run_count = 1usize;
    let mut total_bytes = seg_len;

    if seg_len == 0 || seg_len > u16::MAX as usize || seg_len > UDP_GSO_MAX_PAYLOAD_BYTES {
        return Some((run_count, seg_len, total_bytes));
    }

    let max_segs = UDP_GSO_MAX_SEGMENTS.min(out_indices.len());
    for j in (start + 1)..n {
        if consumed[j] || peers[j] != *peer {
            continue;
        }
        let next_len = lens[j];
        if next_len == 0
            || run_count >= max_segs
            || total_bytes.saturating_add(next_len) > UDP_GSO_MAX_PAYLOAD_BYTES
        {
            break;
        }
        if next_len == seg_len {
            consumed[j] = true;
            out_indices[run_count] = j;
            run_count += 1;
            total_bytes += next_len;
        } else if next_len < seg_len {
            // Linux UDP_SEGMENT 允许最后一帧作为更短的 tail 分段，但之后必须终止本批次。
            consumed[j] = true;
            out_indices[run_count] = j;
            run_count += 1;
            total_bytes += next_len;
            break;
        } else {
            // 后续帧大于首帧：为严格保持该 peer 的 FIFO 顺序，立即终止本批次。
            break;
        }
    }

    Some((run_count, seg_len, total_bytes))
}

/// 跨平台纯函数：按 `UDP_GRO` 分段尺寸切分接收缓冲区间（无 GRO 或分段不合法时整体返回 1 段）。
#[inline]
pub(crate) fn next_gro_segment(
    total_bytes: usize,
    gro_seg_size: Option<usize>,
    cursor: &mut usize,
) -> Option<(usize, usize)> {
    if *cursor >= total_bytes {
        return None;
    }
    let start = *cursor;
    let end = match gro_seg_size {
        Some(seg) if seg > 0 && seg < total_bytes => start.saturating_add(seg).min(total_bytes),
        _ => total_bytes,
    };
    *cursor = end;
    Some((start, end))
}

fn active_bound_addrs() -> &'static Mutex<HashSet<SocketAddr>> {
    static REGISTRY: OnceLock<Mutex<HashSet<SocketAddr>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

struct AddrReservation(SocketAddr);

impl AddrReservation {
    fn reserve(addr: SocketAddr) -> io::Result<Self> {
        let mut guard = active_bound_addrs()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.insert(addr) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("dataplane address {addr} already bound by another instance"),
            ));
        }
        Ok(Self(addr))
    }
}

impl Drop for AddrReservation {
    fn drop(&mut self) {
        let mut guard = active_bound_addrs()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.0);
    }
}

/// 单个 UDP 数据面统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpServerStats {
    pub forwarded: u64,
    pub local_delivered: u64,
    pub dropped: u64,
    pub gso_tx_batches: u64,
    pub gso_tx_packets: u64,
    pub gso_fallbacks: u64,
    pub gro_rx_batches: u64,
    pub gro_rx_packets: u64,
}

#[derive(Default)]
struct SharedCounters {
    forwarded: Arc<AtomicU64>,
    local_delivered: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    gso_tx_batches: Arc<AtomicU64>,
    gso_tx_packets: Arc<AtomicU64>,
    gso_fallbacks: Arc<AtomicU64>,
    gro_rx_batches: Arc<AtomicU64>,
    gro_rx_packets: Arc<AtomicU64>,
}

impl SharedCounters {
    fn new() -> Self {
        Self::default()
    }

    fn clone_arcs(&self) -> Self {
        Self {
            forwarded: Arc::clone(&self.forwarded),
            local_delivered: Arc::clone(&self.local_delivered),
            dropped: Arc::clone(&self.dropped),
            gso_tx_batches: Arc::clone(&self.gso_tx_batches),
            gso_tx_packets: Arc::clone(&self.gso_tx_packets),
            gso_fallbacks: Arc::clone(&self.gso_fallbacks),
            gro_rx_batches: Arc::clone(&self.gro_rx_batches),
            gro_rx_packets: Arc::clone(&self.gro_rx_packets),
        }
    }

    fn snapshot(&self) -> UdpServerStats {
        UdpServerStats {
            forwarded: self.forwarded.load(Ordering::Relaxed),
            local_delivered: self.local_delivered.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            gso_tx_batches: self.gso_tx_batches.load(Ordering::Relaxed),
            gso_tx_packets: self.gso_tx_packets.load(Ordering::Relaxed),
            gso_fallbacks: self.gso_fallbacks.load(Ordering::Relaxed),
            gro_rx_batches: self.gro_rx_batches.load(Ordering::Relaxed),
            gro_rx_packets: self.gro_rx_packets.load(Ordering::Relaxed),
        }
    }
}

/// 多线程 UDP 转发服务器。
pub struct DataPlaneUdpServer {
    local_addr: SocketAddr,
    base_caps: UdpOffloadCaps,
    gso_runtime_active: Arc<AtomicBool>,
    worker_count: usize,
    stop: Arc<AtomicBool>,
    counters: SharedCounters,
    egress: DataPlaneEgress,
    handles: Vec<JoinHandle<()>>,
    _reservation: Option<AddrReservation>,
}

#[cfg(unix)]
fn bind_socket_with_buffers(addr: SocketAddr, reuse_port: bool) -> io::Result<(UdpSocket, bool)> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let reuseport_ok = if reuse_port {
        sock.set_reuse_port(true).is_ok()
    } else {
        false
    };
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.bind(&addr.into())?;
    let std_sock: UdpSocket = sock.into();
    std_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    Ok((std_sock, reuseport_ok))
}

#[cfg(not(unix))]
fn bind_socket_with_buffers(addr: SocketAddr, _reuse_port: bool) -> io::Result<(UdpSocket, bool)> {
    let sock = UdpSocket::bind(addr)?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    Ok((sock, false))
}

fn clone_all_workers(base: UdpSocket, worker_count: usize) -> io::Result<Vec<UdpSocket>> {
    let mut socks = Vec::with_capacity(worker_count);
    socks.push(base);
    for _ in 1..worker_count {
        socks.push(socks[0].try_clone()?);
    }
    Ok(socks)
}

/// 尝试以 `SO_REUSEPORT` 创建整组 worker 套接字；任一 worker 失败时原子丢弃已建半成品并整组回退为单套接字独占克隆。
fn open_worker_sockets_with_fallback<F>(
    bind_addr: SocketAddr,
    worker_count: usize,
    reuse_port: bool,
    mut opener: F,
) -> io::Result<(Vec<UdpSocket>, bool)>
where
    F: FnMut(SocketAddr, bool, usize) -> io::Result<(UdpSocket, bool)>,
{
    if !reuse_port || worker_count <= 1 {
        let (base, _) = opener(bind_addr, false, 0)?;
        return Ok((clone_all_workers(base, worker_count)?, false));
    }

    let (first, rp0) = opener(bind_addr, true, 0)?;
    let actual_addr = first.local_addr()?;
    if !rp0 {
        drop(first);
        let (base, _) = opener(bind_addr, false, 0)?;
        return Ok((clone_all_workers(base, worker_count)?, false));
    }

    let mut socks = Vec::with_capacity(worker_count);
    socks.push(first);
    for idx in 1..worker_count {
        match opener(actual_addr, true, idx) {
            Ok((s, true)) => socks.push(s),
            Ok((_, false)) | Err(_) => {
                // 任一 worker 复用失败：整组释放并回退到单独占套接字克隆，杜绝半混合复用。
                drop(socks);
                let (base, _) = opener(bind_addr, false, 0)?;
                return Ok((clone_all_workers(base, worker_count)?, false));
            }
        }
    }
    Ok((socks, true))
}

#[cfg(target_os = "linux")]
mod linux_loop {
    use super::*;
    use std::io::{IoSlice, IoSliceMut};
    use std::os::fd::{AsRawFd, RawFd};

    use nix::errno::Errno;
    use nix::sys::socket::{
        recvmmsg, recvmsg, sendmmsg, ControlMessage, ControlMessageOwned, MsgFlags, MultiHeaders,
        SockaddrStorage,
    };

    #[inline]
    fn sockaddr_to_std(ss: &SockaddrStorage) -> Option<SocketAddr> {
        ss.as_sockaddr_in()
            .map(|v4| SocketAddr::from(*v4))
            .or_else(|| ss.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6)))
    }

    #[inline]
    fn is_gso_fallback_errno(err: Errno) -> bool {
        matches!(
            err,
            Errno::EIO | Errno::EINVAL | Errno::EMSGSIZE | Errno::ENOPROTOOPT | Errno::EOPNOTSUPP
        )
    }

    struct TxBatch<'a> {
        slots: &'a [usize; WORKER_MAX_TX_QUEUE],
        offsets: &'a [usize; WORKER_MAX_TX_QUEUE],
        lens: &'a [usize; WORKER_MAX_TX_QUEUE],
        addrs: &'a [Option<SockaddrStorage>; WORKER_MAX_TX_QUEUE],
        count: usize,
    }

    #[allow(clippy::too_many_arguments)]
    fn flush_tx_batch_with_sender<G, P>(
        pool: &SlabPool,
        batch: &TxBatch<'_>,
        gso_tx_buf: &mut [u8],
        gso_runtime_active: &AtomicBool,
        counters: &SharedCounters,
        drop_count: &mut u64,
        mut send_gso: G,
        mut send_plain: P,
    ) where
        G: FnMut(&[u8], SockaddrStorage, u16) -> Result<usize, Errno>,
        P: FnMut(&[usize], &SlabPool, &TxBatch<'_>) -> (u64, u64),
    {
        if batch.count == 0 {
            return;
        }
        let mut plain_indices = [0usize; WORKER_MAX_TX_QUEUE];
        let mut plain_count = 0usize;
        let mut flush_plain = |indices: &[usize]| {
            let (sent_ok, sent_drop) = send_plain(indices, pool, batch);
            if sent_ok > 0 {
                counters.forwarded.fetch_add(sent_ok, Ordering::Relaxed);
            }
            *drop_count += sent_drop;
        };

        if gso_runtime_active.load(Ordering::Acquire) && batch.count >= 2 {
            let mut consumed = [false; WORKER_MAX_TX_QUEUE];
            let mut run_indices = [0usize; WORKER_MAX_TX_QUEUE];
            while let Some((run_count, seg_len, total_bytes)) = plan_gso_run(
                &batch.addrs[..batch.count],
                &batch.lens[..batch.count],
                &mut consumed[..batch.count],
                &mut run_indices,
            ) {
                if run_count >= 2
                    && gso_runtime_active.load(Ordering::Acquire)
                    && total_bytes <= gso_tx_buf.len()
                {
                    // A previous run may contain an earlier packet for this peer.
                    // Send it before this later GSO run, including prior fallbacks.
                    if plain_count > 0 {
                        flush_plain(&plain_indices[..plain_count]);
                        plain_count = 0;
                    }
                    let mut pos = 0usize;
                    for &idx in &run_indices[..run_count] {
                        let start = batch.offsets[idx];
                        let len = batch.lens[idx];
                        let slice = &pool.slot(batch.slots[idx])[start..start + len];
                        gso_tx_buf[pos..pos + len].copy_from_slice(slice);
                        pos += len;
                    }
                    let dst = batch.addrs[run_indices[0]].expect("tx_addr present");
                    // Re-check after draining pending plain packets; another worker
                    // may have disabled GSO while we were waiting for the socket.
                    if !gso_runtime_active.load(Ordering::Acquire) {
                        for &idx in &run_indices[..run_count] {
                            plain_indices[plain_count] = idx;
                            plain_count += 1;
                        }
                        continue;
                    }
                    match send_gso(&gso_tx_buf[..pos], dst, seg_len as u16) {
                        Ok(sent) if sent >= 1 => {
                            counters
                                .forwarded
                                .fetch_add(run_count as u64, Ordering::Relaxed);
                            counters.gso_tx_batches.fetch_add(1, Ordering::Relaxed);
                            counters
                                .gso_tx_packets
                                .fetch_add(run_count as u64, Ordering::Relaxed);
                            continue;
                        }
                        Err(e) if is_gso_fallback_errno(e) => {
                            // 内核/网卡拒绝 UDP_SEGMENT：立即永久降级为普通 sendmmsg，
                            // 并将本批全部报文转入 plain_indices 保证零丢包！
                            gso_runtime_active.store(false, Ordering::Release);
                            counters.gso_fallbacks.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Errno::EINTR) => {}
                        Err(_) | Ok(_) => {}
                    }
                }
                for &idx in &run_indices[..run_count] {
                    plain_indices[plain_count] = idx;
                    plain_count += 1;
                }
            }
        } else {
            for (i, slot) in plain_indices.iter_mut().enumerate().take(batch.count) {
                *slot = i;
            }
            plain_count = batch.count;
        }

        if plain_count > 0 {
            flush_plain(&plain_indices[..plain_count]);
        }
    }

    fn flush_plain_indices_mmsg(
        fd: RawFd,
        tx_headers: &mut MultiHeaders<SockaddrStorage>,
        indices: &[usize],
        pool: &SlabPool,
        batch: &TxBatch<'_>,
    ) -> (u64, u64) {
        let mut sent_total = 0u64;
        let mut drop_total = 0u64;
        let mut offset = 0usize;
        let mut chunk_addrs: [Option<SockaddrStorage>; WORKER_MAX_TX_QUEUE] =
            [None; WORKER_MAX_TX_QUEUE];

        while offset < indices.len() {
            let rem = indices.len() - offset;
            for i in 0..rem {
                chunk_addrs[i] = batch.addrs[indices[offset + i]];
            }
            let slices: [[IoSlice<'_>; 1]; WORKER_MAX_TX_QUEUE] = std::array::from_fn(|i| {
                if i < rem {
                    let idx = indices[offset + i];
                    let start = batch.offsets[idx];
                    let len = batch.lens[idx];
                    [IoSlice::new(
                        &pool.slot(batch.slots[idx])[start..start + len],
                    )]
                } else {
                    [IoSlice::new(&[])]
                }
            });
            match sendmmsg(
                fd,
                tx_headers,
                &slices[..rem],
                &chunk_addrs[..rem],
                [],
                MsgFlags::empty(),
            ) {
                Ok(results) => {
                    let sent = results.count();
                    if sent == 0 {
                        drop_total += rem as u64;
                        break;
                    }
                    sent_total += sent as u64;
                    offset += sent;
                }
                Err(Errno::EINTR) => continue,
                Err(_) => {
                    drop_total += rem as u64;
                    break;
                }
            }
        }
        (sent_total, drop_total)
    }

    /// 零堆分配 GSO 超级报文发送（通过预分配 1 槽 `MultiHeaders` 的 `sendmmsg`，规避 `nix::sendmsg` 每次分配 `cmsg_buffer`）。
    fn send_gso_zero_alloc(
        fd: RawFd,
        gso_tx_headers: &mut MultiHeaders<SockaddrStorage>,
        payload: &[u8],
        dst: SockaddrStorage,
        seg_size: u16,
    ) -> Result<usize, Errno> {
        let iovs = [[IoSlice::new(payload)]];
        let addrs = [Some(dst)];
        let cmsgs = [ControlMessage::UdpGsoSegments(&seg_size)];
        sendmmsg(fd, gso_tx_headers, &iovs, addrs, cmsgs, MsgFlags::empty()).map(|res| res.count())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_worker_loop(
        sock: UdpSocket,
        mut pool: SlabPool,
        mut worker: DataPlaneWorker,
        external_handler: Option<Arc<dyn ExternalDatagramHandler>>,
        allow_non_loopback: bool,
        gro_enabled: bool,
        gso_runtime_active: Arc<AtomicBool>,
        stop_flag: Arc<AtomicBool>,
        counters: SharedCounters,
    ) {
        let fd = sock.as_raw_fd();
        let batch = UDP_BATCH_SIZE.min(pool.capacity()).max(1);
        let mut rx_headers = MultiHeaders::<SockaddrStorage>::preallocate(batch, None);
        let mut tx_headers =
            MultiHeaders::<SockaddrStorage>::preallocate(WORKER_MAX_TX_QUEUE, None);
        // 关键零堆分配不变量：gso_tx_headers 独立预分配 1 槽 + cmsg_space!(u16)，
        // 永不与普通 tx_headers 混用。
        let mut gso_tx_headers =
            MultiHeaders::<SockaddrStorage>::preallocate(1, Some(nix::cmsg_space!(u16)));
        let mut gso_tx_buf = vec![0u8; 65_536].into_boxed_slice();
        let mut gro_rx_buf = vec![0u8; GRO_RX_BUF_BYTES].into_boxed_slice();
        let mut gro_cmsg_buf = nix::cmsg_space!(i32);

        let mut rx_lens = [0usize; UDP_BATCH_SIZE];
        let mut rx_srcs: [Option<SocketAddr>; UDP_BATCH_SIZE] = [None; UDP_BATCH_SIZE];
        let mut tx_slots = [0usize; WORKER_MAX_TX_QUEUE];
        let mut tx_offsets = [0usize; WORKER_MAX_TX_QUEUE];
        let mut tx_lens = [0usize; WORKER_MAX_TX_QUEUE];
        let mut tx_addrs: [Option<SockaddrStorage>; WORKER_MAX_TX_QUEUE] =
            [None; WORKER_MAX_TX_QUEUE];

        while !stop_flag.load(Ordering::Relaxed) {
            let mut tx_count = 0usize;
            let mut local_count = 0u64;
            let mut drop_count = 0u64;

            if gro_enabled {
                // 使用 `recvmsg`（而非 `recvmmsg`）接收 GRO 报文，避免 nix `recvmmsg` 在非 GRO 帧后
                // 未重置 `msg_controllen` 导致后续 GRO 控制消息被截断的缺陷，同时保持 0 堆分配。
                let mut first_was_coalesced = false;
                let mut drained_packets = 0usize;

                loop {
                    let flags = if drained_packets == 0 {
                        MsgFlags::empty()
                    } else {
                        MsgFlags::MSG_DONTWAIT
                    };
                    let (total_bytes, src_addr, gro_seg_size) = {
                        let mut iov = [IoSliceMut::new(&mut gro_rx_buf[..])];
                        match recvmsg::<SockaddrStorage>(
                            fd,
                            &mut iov,
                            Some(&mut gro_cmsg_buf),
                            flags,
                        ) {
                            Ok(msg) => {
                                let src = msg.address.and_then(|a| sockaddr_to_std(&a));
                                let mut seg_sz: Option<usize> = None;
                                if let Ok(cmsgs) = msg.cmsgs() {
                                    for cmsg in cmsgs {
                                        if let ControlMessageOwned::UdpGroSegments(sz) = cmsg {
                                            if sz > 0 {
                                                seg_sz = Some(sz as usize);
                                            }
                                        }
                                    }
                                }
                                (msg.bytes, src, seg_sz)
                            }
                            Err(Errno::EAGAIN | Errno::EINTR) => break,
                            Err(_) => {
                                drop_count += 1;
                                break;
                            }
                        }
                    };

                    if total_bytes == 0 {
                        break;
                    }

                    let coalesced = gro_seg_size.is_some_and(|s| s > 0 && s < total_bytes);
                    if coalesced {
                        counters.gro_rx_batches.fetch_add(1, Ordering::Relaxed);
                        if drained_packets == 0 {
                            first_was_coalesced = true;
                        }
                    }

                    let mut cursor = 0usize;
                    while let Some((start, end)) =
                        next_gro_segment(total_bytes, gro_seg_size, &mut cursor)
                    {
                        if coalesced {
                            counters.gro_rx_packets.fetch_add(1, Ordering::Relaxed);
                        }
                        drained_packets += 1;
                        let seg_len = end - start;

                        if !allow_non_loopback && src_addr.is_some_and(|a| !a.ip().is_loopback()) {
                            drop_count += 1;
                            continue;
                        }

                        let mut pass_to_session = true;
                        if let (Some(handler), Some(src)) = (&external_handler, src_addr) {
                            match handler.handle_datagram(src, &gro_rx_buf[start..end]) {
                                ExternalDatagramAction::PassToSessionWorker => {}
                                ExternalDatagramAction::ForwardSlice { dst, offset, len } => {
                                    pass_to_session = false;
                                    if (allow_non_loopback || dst.ip().is_loopback())
                                        && offset.saturating_add(len) <= seg_len
                                    {
                                        if len <= pool.slot_bytes() {
                                            let slot_idx = tx_count;
                                            pool.slot_mut(slot_idx)[..len].copy_from_slice(
                                                &gro_rx_buf[start + offset..start + offset + len],
                                            );
                                            tx_slots[tx_count] = slot_idx;
                                            tx_offsets[tx_count] = 0;
                                            tx_lens[tx_count] = len;
                                            tx_addrs[tx_count] = Some(SockaddrStorage::from(dst));
                                            tx_count += 1;
                                        } else if sock
                                            .send_to(
                                                &gro_rx_buf[start + offset..start + offset + len],
                                                dst,
                                            )
                                            .is_ok()
                                        {
                                            counters.forwarded.fetch_add(1, Ordering::Relaxed);
                                        } else {
                                            drop_count += 1;
                                        }
                                    } else {
                                        drop_count += 1;
                                    }
                                }
                                ExternalDatagramAction::ReplyInline { dst, buf, len } => {
                                    pass_to_session = false;
                                    let len = len.min(EXTERNAL_INLINE_REPLY_MAX);
                                    if (allow_non_loopback || dst.ip().is_loopback()) && len > 0 {
                                        let slot_idx = tx_count;
                                        pool.slot_mut(slot_idx)[..len].copy_from_slice(&buf[..len]);
                                        tx_slots[tx_count] = slot_idx;
                                        tx_offsets[tx_count] = 0;
                                        tx_lens[tx_count] = len;
                                        tx_addrs[tx_count] = Some(SockaddrStorage::from(dst));
                                        tx_count += 1;
                                    } else {
                                        drop_count += 1;
                                    }
                                }
                                ExternalDatagramAction::Consumed => {
                                    pass_to_session = false;
                                }
                                ExternalDatagramAction::Drop => {
                                    pass_to_session = false;
                                    drop_count += 1;
                                }
                            }
                        }

                        if pass_to_session {
                            match worker.process_in_place(&mut gro_rx_buf[start..end], seg_len) {
                                ForwardResult::Forwarded {
                                    next_session,
                                    frame_len,
                                } => {
                                    if let Some(dst) = worker.peer_addr(&next_session) {
                                        if allow_non_loopback || dst.ip().is_loopback() {
                                            if frame_len <= pool.slot_bytes() {
                                                let slot_idx = tx_count;
                                                pool.slot_mut(slot_idx)[..frame_len]
                                                    .copy_from_slice(
                                                        &gro_rx_buf[start..start + frame_len],
                                                    );
                                                tx_slots[tx_count] = slot_idx;
                                                tx_offsets[tx_count] = 0;
                                                tx_lens[tx_count] = frame_len;
                                                tx_addrs[tx_count] =
                                                    Some(SockaddrStorage::from(dst));
                                                tx_count += 1;
                                            } else if sock
                                                .send_to(&gro_rx_buf[start..start + frame_len], dst)
                                                .is_ok()
                                            {
                                                counters.forwarded.fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                drop_count += 1;
                                            }
                                        } else {
                                            drop_count += 1;
                                        }
                                    } else {
                                        drop_count += 1;
                                    }
                                }
                                ForwardResult::LocalDeliver { .. } => {
                                    local_count += 1;
                                }
                                ForwardResult::Dropped(_) => {
                                    drop_count += 1;
                                }
                            }
                        }

                        if tx_count == WORKER_MAX_TX_QUEUE {
                            let tx_batch = TxBatch {
                                slots: &tx_slots,
                                offsets: &tx_offsets,
                                lens: &tx_lens,
                                addrs: &tx_addrs,
                                count: tx_count,
                            };
                            flush_tx_batch_with_sender(
                                &pool,
                                &tx_batch,
                                &mut gso_tx_buf,
                                &gso_runtime_active,
                                &counters,
                                &mut drop_count,
                                |payload, dst, seg_size| {
                                    send_gso_zero_alloc(
                                        fd,
                                        &mut gso_tx_headers,
                                        payload,
                                        dst,
                                        seg_size,
                                    )
                                },
                                |indices, p, b| {
                                    flush_plain_indices_mmsg(fd, &mut tx_headers, indices, p, b)
                                },
                            );
                            tx_count = 0;
                        }
                    }

                    // 已经收到 GRO 超级帧或达到单轮批处理上限时立即刷出发送队列。
                    if first_was_coalesced || drained_packets >= UDP_BATCH_SIZE {
                        break;
                    }
                }
            } else {
                let received = {
                    let mut slot_iter = pool.chunks_mut(batch);
                    let mut iovs: [[IoSliceMut<'_>; 1]; UDP_BATCH_SIZE] =
                        std::array::from_fn(|_| {
                            [IoSliceMut::new(slot_iter.next().unwrap_or(&mut []))]
                        });
                    match recvmmsg(
                        fd,
                        &mut rx_headers,
                        &mut iovs[..batch],
                        MsgFlags::MSG_WAITFORONE,
                        None,
                    ) {
                        Ok(results) => {
                            let mut n_rx = 0usize;
                            for res in results {
                                if n_rx < batch {
                                    rx_lens[n_rx] = res.bytes;
                                    rx_srcs[n_rx] = res.address.and_then(|a| sockaddr_to_std(&a));
                                    n_rx += 1;
                                }
                            }
                            n_rx
                        }
                        Err(Errno::EAGAIN | Errno::EINTR) => continue,
                        Err(_) => {
                            counters.dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                };

                if received == 0 {
                    continue;
                }

                for slot_idx in 0..received {
                    let n = rx_lens[slot_idx];
                    let src_addr = rx_srcs[slot_idx];
                    if !allow_non_loopback && src_addr.is_some_and(|a| !a.ip().is_loopback()) {
                        drop_count += 1;
                        continue;
                    }

                    let buf = pool.slot_mut(slot_idx);
                    let mut pass_to_session = true;
                    if let (Some(handler), Some(src)) = (&external_handler, src_addr) {
                        match handler.handle_datagram(src, &buf[..n]) {
                            ExternalDatagramAction::PassToSessionWorker => {}
                            ExternalDatagramAction::ForwardSlice { dst, offset, len } => {
                                pass_to_session = false;
                                if (allow_non_loopback || dst.ip().is_loopback())
                                    && offset.saturating_add(len) <= n
                                {
                                    tx_slots[tx_count] = slot_idx;
                                    tx_offsets[tx_count] = offset;
                                    tx_lens[tx_count] = len;
                                    tx_addrs[tx_count] = Some(SockaddrStorage::from(dst));
                                    tx_count += 1;
                                } else {
                                    drop_count += 1;
                                }
                            }
                            ExternalDatagramAction::ReplyInline {
                                dst,
                                buf: reply_buf,
                                len,
                            } => {
                                pass_to_session = false;
                                let len = len.min(EXTERNAL_INLINE_REPLY_MAX);
                                if (allow_non_loopback || dst.ip().is_loopback())
                                    && len > 0
                                    && len <= buf.len()
                                {
                                    buf[..len].copy_from_slice(&reply_buf[..len]);
                                    tx_slots[tx_count] = slot_idx;
                                    tx_offsets[tx_count] = 0;
                                    tx_lens[tx_count] = len;
                                    tx_addrs[tx_count] = Some(SockaddrStorage::from(dst));
                                    tx_count += 1;
                                } else {
                                    drop_count += 1;
                                }
                            }
                            ExternalDatagramAction::Consumed => {
                                pass_to_session = false;
                            }
                            ExternalDatagramAction::Drop => {
                                pass_to_session = false;
                                drop_count += 1;
                            }
                        }
                    }

                    if pass_to_session {
                        match worker.process_in_place(buf, n) {
                            ForwardResult::Forwarded {
                                next_session,
                                frame_len,
                            } => {
                                if let Some(dst) = worker.peer_addr(&next_session) {
                                    if allow_non_loopback || dst.ip().is_loopback() {
                                        tx_slots[tx_count] = slot_idx;
                                        tx_offsets[tx_count] = 0;
                                        tx_lens[tx_count] = frame_len;
                                        tx_addrs[tx_count] = Some(SockaddrStorage::from(dst));
                                        tx_count += 1;
                                    } else {
                                        drop_count += 1;
                                    }
                                } else {
                                    drop_count += 1;
                                }
                            }
                            ForwardResult::LocalDeliver { .. } => {
                                local_count += 1;
                            }
                            ForwardResult::Dropped(_) => {
                                drop_count += 1;
                            }
                        }
                    }
                }
            }

            if tx_count > 0 {
                let tx_batch = TxBatch {
                    slots: &tx_slots,
                    offsets: &tx_offsets,
                    lens: &tx_lens,
                    addrs: &tx_addrs,
                    count: tx_count,
                };
                flush_tx_batch_with_sender(
                    &pool,
                    &tx_batch,
                    &mut gso_tx_buf,
                    &gso_runtime_active,
                    &counters,
                    &mut drop_count,
                    |payload, dst, seg_size| {
                        send_gso_zero_alloc(fd, &mut gso_tx_headers, payload, dst, seg_size)
                    },
                    |indices, p, b| flush_plain_indices_mmsg(fd, &mut tx_headers, indices, p, b),
                );
            }

            if local_count > 0 {
                counters
                    .local_delivered
                    .fetch_add(local_count, Ordering::Relaxed);
            }
            if drop_count > 0 {
                counters.dropped.fetch_add(drop_count, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    mod gso_fallback_tests {
        use super::*;

        #[test]
        fn gso_eio_fallback_disables_gso_and_delivers_all_packets_via_plain_sendmmsg() {
            let mut pool = SlabPool::new(8, 256);
            let dst: SocketAddr = "127.0.0.1:41000".parse().unwrap();
            let dst_ss = SockaddrStorage::from(dst);
            let mut tx_slots = [0usize; WORKER_MAX_TX_QUEUE];
            let tx_offsets = [0usize; WORKER_MAX_TX_QUEUE];
            let mut tx_lens = [0usize; WORKER_MAX_TX_QUEUE];
            let mut tx_addrs: [Option<SockaddrStorage>; WORKER_MAX_TX_QUEUE] =
                [None; WORKER_MAX_TX_QUEUE];

            for i in 0..4 {
                pool.slot_mut(i)[..64].fill((i + 1) as u8);
                tx_slots[i] = i;
                tx_lens[i] = 64;
                tx_addrs[i] = Some(dst_ss);
            }
            let batch = TxBatch {
                slots: &tx_slots,
                offsets: &tx_offsets,
                lens: &tx_lens,
                addrs: &tx_addrs,
                count: 4,
            };
            let mut gso_buf = vec![0u8; 4096];
            let gso_runtime = AtomicBool::new(true);
            let counters = SharedCounters::new();
            let mut drop_count = 0u64;
            let mut plain_received = Vec::new();

            flush_tx_batch_with_sender(
                &pool,
                &batch,
                &mut gso_buf,
                &gso_runtime,
                &counters,
                &mut drop_count,
                |_payload, _dst, _seg| Err(Errno::EIO),
                |indices, p, b| {
                    for &idx in indices {
                        let start = b.offsets[idx];
                        let len = b.lens[idx];
                        plain_received.push(p.slot(b.slots[idx])[start..start + len].to_vec());
                    }
                    (indices.len() as u64, 0)
                },
            );

            assert!(!gso_runtime.load(Ordering::Acquire));
            assert_eq!(drop_count, 0);
            assert_eq!(plain_received.len(), 4);
            assert_eq!(plain_received[0], vec![1u8; 64]);
            assert_eq!(plain_received[3], vec![4u8; 64]);
            let st = counters.snapshot();
            assert_eq!(st.gso_fallbacks, 1);
            assert_eq!(st.gso_tx_batches, 0);
            assert_eq!(st.forwarded, 4);

            // Model a subsequent flush in another worker: the shared disabled
            // flag must prevent a second GSO syscall.
            flush_tx_batch_with_sender(
                &pool,
                &batch,
                &mut gso_buf,
                &gso_runtime,
                &counters,
                &mut drop_count,
                |_payload, _dst, _seg| panic!("GSO remained active after shared fallback"),
                |indices, _p, _b| (indices.len() as u64, 0),
            );
            assert_eq!(counters.snapshot().forwarded, 8);
        }

        #[test]
        fn mixed_lengths_and_transient_gso_failure_preserve_peer_send_order() {
            for lengths in [[100, 200, 200, 300], [100, 100, 200, 200]] {
                let mut pool = SlabPool::new(8, 512);
                let dst = SockaddrStorage::from("127.0.0.1:41000".parse::<SocketAddr>().unwrap());
                let mut slots = [0; WORKER_MAX_TX_QUEUE];
                let offsets = [0; WORKER_MAX_TX_QUEUE];
                let mut lens = [0; WORKER_MAX_TX_QUEUE];
                let mut addrs = [None; WORKER_MAX_TX_QUEUE];
                for (idx, len) in lengths.into_iter().enumerate() {
                    pool.slot_mut(idx)[..len].fill((idx + 1) as u8);
                    slots[idx] = idx;
                    lens[idx] = len;
                    addrs[idx] = Some(dst);
                }
                let batch = TxBatch {
                    slots: &slots,
                    offsets: &offsets,
                    lens: &lens,
                    addrs: &addrs,
                    count: 4,
                };
                let mut gso_buf = vec![0; 4096];
                let runtime = AtomicBool::new(true);
                let counters = SharedCounters::new();
                let mut dropped = 0;
                let observed = std::cell::RefCell::new(Vec::new());
                flush_tx_batch_with_sender(
                    &pool,
                    &batch,
                    &mut gso_buf,
                    &runtime,
                    &counters,
                    &mut dropped,
                    |payload, _dst, seg| {
                        if seg == 100 {
                            return Err(Errno::EINTR);
                        }
                        observed
                            .borrow_mut()
                            .extend(payload.chunks(seg as usize).map(|packet| packet[0]));
                        Ok(1)
                    },
                    |indices, p, b| {
                        observed
                            .borrow_mut()
                            .extend(indices.iter().map(|&idx| p.slot(b.slots[idx])[0]));
                        (indices.len() as u64, 0)
                    },
                );
                assert_eq!(observed.into_inner(), vec![1, 2, 3, 4]);
                assert_eq!(dropped, 0);
                assert_eq!(counters.snapshot().forwarded, 4);
                assert_eq!(counters.snapshot().gso_tx_batches, 1);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    sock: UdpSocket,
    mut pool: SlabPool,
    mut worker: DataPlaneWorker,
    external_handler: Option<Arc<dyn ExternalDatagramHandler>>,
    allow_non_loopback: bool,
    _gro_enabled: bool,
    _gso_runtime_active: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    counters: SharedCounters,
) {
    let Some(slot) = pool.acquire() else {
        return;
    };
    let buf = pool.slot_mut(slot);
    while !stop_flag.load(Ordering::Relaxed) {
        match sock.recv_from(buf) {
            Ok((n, src)) => {
                if !allow_non_loopback && !src.ip().is_loopback() {
                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let mut pass_to_session = true;
                if let Some(ref handler) = external_handler {
                    match handler.handle_datagram(src, &buf[..n]) {
                        ExternalDatagramAction::PassToSessionWorker => {}
                        ExternalDatagramAction::ForwardSlice { dst, offset, len } => {
                            pass_to_session = false;
                            if (allow_non_loopback || dst.ip().is_loopback())
                                && offset.saturating_add(len) <= n
                                && sock.send_to(&buf[offset..offset + len], dst).is_ok()
                            {
                                counters.forwarded.fetch_add(1, Ordering::Relaxed);
                            } else {
                                counters.dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ExternalDatagramAction::ReplyInline {
                            dst,
                            buf: reply,
                            len,
                        } => {
                            pass_to_session = false;
                            let len = len.min(EXTERNAL_INLINE_REPLY_MAX);
                            if (allow_non_loopback || dst.ip().is_loopback())
                                && len > 0
                                && sock.send_to(&reply[..len], dst).is_ok()
                            {
                                counters.forwarded.fetch_add(1, Ordering::Relaxed);
                            } else {
                                counters.dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ExternalDatagramAction::Consumed => {
                            pass_to_session = false;
                        }
                        ExternalDatagramAction::Drop => {
                            pass_to_session = false;
                            counters.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if pass_to_session {
                    match worker.process_in_place(buf, n) {
                        ForwardResult::Forwarded {
                            next_session,
                            frame_len,
                        } => {
                            if let Some(dst) = worker.peer_addr(&next_session) {
                                if (allow_non_loopback || dst.ip().is_loopback())
                                    && sock.send_to(&buf[..frame_len], dst).is_ok()
                                {
                                    counters.forwarded.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                counters.dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ForwardResult::LocalDeliver { .. } => {
                            counters.local_delivered.fetch_add(1, Ordering::Relaxed);
                        }
                        ForwardResult::Dropped(_) => {
                            counters.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => {
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pool.release(slot);
}

impl DataPlaneUdpServer {
    /// 启动单/多 worker UDP 转发服务（默认安全回环、独占端口、不启用 GSO/GRO）。
    pub fn bind(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
    ) -> io::Result<Self> {
        let mut cfg = DataPlaneConfig::loopback(bind_addr, local_short);
        cfg.workers = workers.max(1);
        cfg.slab_slots = slab_slots;
        Self::bind_with_config(cfg, fib_store)
    }

    /// 显式启用同实例多 worker `SO_REUSEPORT` 绑定（默认安全回环）。
    pub fn bind_with_reuseport(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
    ) -> io::Result<Self> {
        let mut cfg = DataPlaneConfig::loopback(bind_addr, local_short);
        cfg.workers = workers.max(1);
        cfg.slab_slots = slab_slots;
        cfg.reuseport = true;
        Self::bind_with_config(cfg, fib_store)
    }

    /// 按完整 [`DataPlaneConfig`] 启动生产安全数据面。
    pub fn bind_with_config(config: DataPlaneConfig, fib_store: Arc<FibStore>) -> io::Result<Self> {
        Self::bind_with_config_and_handler(config, fib_store, None)
    }

    /// 按完整 [`DataPlaneConfig`] 启动数据面，并挂载可选零分配外部数据报处理器（如 `nexus-relay`）。
    pub fn bind_with_config_and_handler(
        config: DataPlaneConfig,
        fib_store: Arc<FibStore>,
        external_handler: Option<Arc<dyn ExternalDatagramHandler>>,
    ) -> io::Result<Self> {
        if !config.allow_non_loopback && !config.bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dataplane listener requires loopback unless allow_non_loopback is enabled",
            ));
        }

        let pre_reservation = if config.bind_addr.port() != 0 {
            Some(AddrReservation::reserve(config.bind_addr)?)
        } else {
            None
        };

        let worker_count = config.workers.max(1);
        let (worker_sockets, reuseport_enabled) = open_worker_sockets_with_fallback(
            config.bind_addr,
            worker_count,
            config.reuseport,
            |addr, rp, _idx| bind_socket_with_buffers(addr, rp),
        )?;

        let local_addr = worker_sockets[0].local_addr()?;
        let (udp_gso_supported, udp_gro_supported) = probe_kernel_gso_gro(&worker_sockets[0]);
        let udp_gro_recv_enabled = if cfg!(target_os = "linux") && udp_gro_supported {
            configure_udp_gro_sockets(&worker_sockets, config.enable_gro)
        } else {
            false
        };
        let udp_gso_initial = cfg!(target_os = "linux") && config.enable_gso && udp_gso_supported;
        let gso_runtime_active = Arc::new(AtomicBool::new(udp_gso_initial));

        let base_caps = UdpOffloadCaps {
            batch_mmsg: cfg!(target_os = "linux"),
            udp_gso_supported,
            udp_gro_supported,
            udp_gso_send_enabled: udp_gso_initial,
            udp_gro_recv_enabled,
            reuseport_enabled,
        };

        let reservation = match pre_reservation {
            Some(r) => Some(r),
            None => Some(AddrReservation::reserve(local_addr)?),
        };

        // Reserve and bind first: a rejected duplicate listener must not touch
        // an active owner's nonce state. No worker runs until the guard is attached.
        if let Some(ref nonce_path) = config.nonce_state_file {
            if fib_store.nonce_guard().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "FibStore already has a RestartSafeNonceGuard attached",
                ));
            }
            let guard = Arc::new(RestartSafeNonceGuard::open(nonce_path)?);
            fib_store.attach_nonce_guard(guard)?;
        }

        let stop = Arc::new(AtomicBool::new(false));
        let counters = SharedCounters::new();
        let egress_socket = Arc::new(worker_sockets[0].try_clone()?);
        let egress = DataPlaneEgress {
            socket: egress_socket,
            allow_non_loopback: config.allow_non_loopback,
            forwarded: Arc::clone(&counters.forwarded),
            dropped: Arc::clone(&counters.dropped),
        };

        let shared_replay = ShardedReplayState::for_store(&fib_store);
        let slot_bytes = config.slot_bytes.max(DEFAULT_SLOT_BYTES);
        let min_slots = if cfg!(target_os = "linux") {
            #[cfg(target_os = "linux")]
            {
                config.slab_slots.max(WORKER_MAX_TX_QUEUE)
            }
            #[cfg(not(target_os = "linux"))]
            {
                config.slab_slots.max(UDP_BATCH_SIZE)
            }
        } else {
            config.slab_slots.max(4)
        };

        let mut handles = Vec::with_capacity(worker_count);
        for (idx, sock) in worker_sockets.into_iter().enumerate() {
            let fib = Arc::clone(&fib_store);
            let replay_tbl = Arc::clone(&shared_replay);
            let ext = external_handler.clone();
            let stop_flag = Arc::clone(&stop);
            let worker_counters = counters.clone_arcs();
            let gso_flag = Arc::clone(&gso_runtime_active);
            let local_short = config.local_short;
            let allow_non_loopback = config.allow_non_loopback;

            let handle = thread::Builder::new()
                .name(format!("nexus-dp-udp-{idx}"))
                .spawn(move || {
                    let pool = SlabPool::new(min_slots, slot_bytes);
                    let worker = DataPlaneWorker::new(local_short, fib, replay_tbl);
                    #[cfg(target_os = "linux")]
                    linux_loop::run_worker_loop(
                        sock,
                        pool,
                        worker,
                        ext,
                        allow_non_loopback,
                        udp_gro_recv_enabled,
                        gso_flag,
                        stop_flag,
                        worker_counters,
                    );
                    #[cfg(not(target_os = "linux"))]
                    run_worker_loop(
                        sock,
                        pool,
                        worker,
                        ext,
                        allow_non_loopback,
                        udp_gro_recv_enabled,
                        gso_flag,
                        stop_flag,
                        worker_counters,
                    );
                })?;
            handles.push(handle);
        }

        Ok(Self {
            local_addr,
            base_caps,
            gso_runtime_active,
            worker_count,
            stop,
            counters,
            egress,
            handles,
            _reservation: reservation,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn reuseport_enabled(&self) -> bool {
        self.base_caps.reuseport_enabled
    }

    /// 返回当前数据面的内核卸载能力快照（实时反映运行期 GSO 回退状态）。
    pub fn offload_caps(&self) -> UdpOffloadCaps {
        let mut caps = self.base_caps;
        caps.udp_gso_send_enabled = self.gso_runtime_active.load(Ordering::Acquire);
        caps
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn stats(&self) -> UdpServerStats {
        self.counters.snapshot()
    }

    pub fn egress(&self) -> DataPlaneEgress {
        self.egress.clone()
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        self._reservation.take();
    }
}

impl Drop for DataPlaneUdpServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// 生产级可复用数据面服务句柄（供 `nexus-relay` 与未来 `nexus daemon` 共同消费）。
pub struct DataPlaneServerHandle {
    server: Option<DataPlaneUdpServer>,
    local_addr: SocketAddr,
    worker_count: usize,
    fib_store: Arc<FibStore>,
    egress: DataPlaneEgress,
}

impl DataPlaneServerHandle {
    /// 启动纯加密会话转发数据面。
    pub fn start(config: DataPlaneConfig, fib_store: Arc<FibStore>) -> io::Result<Self> {
        let server = DataPlaneUdpServer::bind_with_config(config, Arc::clone(&fib_store))?;
        let local_addr = server.local_addr();
        let worker_count = server.worker_count();
        let egress = server.egress();
        Ok(Self {
            server: Some(server),
            local_addr,
            worker_count,
            fib_store,
            egress,
        })
    }

    /// 启动带零分配外部数据报处理器的数据面（例如 `nexus-relay` 单端口盲转复用）。
    pub fn start_with_external_handler(
        config: DataPlaneConfig,
        fib_store: Arc<FibStore>,
        handler: Arc<dyn ExternalDatagramHandler>,
    ) -> io::Result<Self> {
        let server = DataPlaneUdpServer::bind_with_config_and_handler(
            config,
            Arc::clone(&fib_store),
            Some(handler),
        )?;
        let local_addr = server.local_addr();
        let worker_count = server.worker_count();
        let egress = server.egress();
        Ok(Self {
            server: Some(server),
            local_addr,
            worker_count,
            fib_store,
            egress,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn offload_caps(&self) -> UdpOffloadCaps {
        self.server
            .as_ref()
            .map_or_else(UdpOffloadCaps::default, DataPlaneUdpServer::offload_caps)
    }

    pub fn stats(&self) -> UdpServerStats {
        self.server
            .as_ref()
            .map_or_else(UdpServerStats::default, DataPlaneUdpServer::stats)
    }

    pub fn fib_store(&self) -> &Arc<FibStore> {
        &self.fib_store
    }

    pub fn publish_fib(&self, snapshot: FibSnapshot) -> u64 {
        self.fib_store.publish(snapshot)
    }

    pub fn nonce_floor(&self) -> u64 {
        self.fib_store
            .nonce_guard()
            .map_or(1, RestartSafeNonceGuard::initial_floor)
    }

    pub fn nonce_guard(&self) -> Option<Arc<RestartSafeNonceGuard>> {
        self.fib_store.nonce_guard_arc()
    }

    pub fn egress(&self) -> DataPlaneEgress {
        self.egress.clone()
    }

    /// 幂等关闭：停止并回收全部数据面 worker 线程，释放端口占领。
    ///
    /// The handle, its FibStore, and any cloned nonce guard still own the persistent
    /// nonce lease until their last reference is dropped. Restart with the same state
    /// file only after dropping these owners; releasing the lease while an old guard
    /// can still reserve counters is unsafe.
    pub fn shutdown(&mut self) {
        if let Some(srv) = self.server.take() {
            srv.shutdown();
        }
    }
}

impl Drop for DataPlaneServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::SessionKeyEntry;
    use nexus_mesh_core::frame::{
        FrameHeader, FrameType, HopHeader, FLAG_ENCRYPTED, FLAG_HAS_HOP_HEADER, HEADER_LEN, TAG_LEN,
    };
    use nexus_mesh_core::types::{CipherSuite, SessionId};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    #[test]
    fn gso_caps_split_probed_vs_enabled() {
        let caps = UdpOffloadCaps::default();
        assert!(!caps.udp_gso_send_enabled);
        assert!(!caps.udp_gro_recv_enabled);
        assert!(!caps.udp_gso_supported);
        assert!(!caps.udp_gro_supported);
    }

    #[test]
    fn default_bind_keeps_gso_and_gro_opt_in_and_honest() {
        let fib = empty_fib();
        let server = DataPlaneUdpServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            NodeShortId([9; 3]),
            fib,
            1,
            64,
        )
        .unwrap();
        let caps = server.offload_caps();
        assert!(!caps.udp_gso_send_enabled);
        assert!(!caps.udp_gro_recv_enabled);
        server.shutdown();
    }

    #[test]
    fn plan_gso_run_coalesces_uniform_tail_interleaved_and_preserves_fifo() {
        // Interleaved peers [A:100, B:200, A:100, A:60, A:100, B:200]
        let peers = [1u8, 2, 1, 1, 1, 2];
        let lens = [100usize, 200, 100, 60, 100, 200];
        let mut consumed = [false; 6];
        let mut out = [0usize; 6];

        // Run 1: Peer 1 -> indices [0, 2, 3] (100, 100, smaller tail 60; stops before index 4!)
        let r1 = plan_gso_run(&peers, &lens, &mut consumed, &mut out).unwrap();
        assert_eq!(r1, (3, 100, 260));
        assert_eq!(&out[..3], &[0, 2, 3]);

        // Run 2: Peer 2 -> indices [1, 5] (200, 200)
        let r2 = plan_gso_run(&peers, &lens, &mut consumed, &mut out).unwrap();
        assert_eq!(r2, (2, 200, 400));
        assert_eq!(&out[..2], &[1, 5]);

        // Run 3: Remaining Peer 1 -> index [4] (100)
        let r3 = plan_gso_run(&peers, &lens, &mut consumed, &mut out).unwrap();
        assert_eq!(r3, (1, 100, 100));
        assert_eq!(&out[..1], &[4]);

        assert!(plan_gso_run(&peers, &lens, &mut consumed, &mut out).is_none());

        // Larger packet breaks FIFO run immediately
        let peers2 = [1u8, 1, 1];
        let lens2 = [100usize, 120, 100];
        let mut consumed2 = [false; 3];
        let mut out2 = [0usize; 3];
        let first = plan_gso_run(&peers2, &lens2, &mut consumed2, &mut out2).unwrap();
        assert_eq!(first, (1, 100, 100));
        assert_eq!(out2[0], 0);
    }

    #[test]
    fn plan_gso_run_respects_max_segments_and_max_payload_bytes() {
        let peers = [1u8; 70];
        let lens = [1200usize; 70];
        let mut consumed = [false; 70];
        let mut out = [0usize; 70];

        // 65400 / 1200 = 54 segments max per GSO super-datagram
        let (cnt, seg, total) = plan_gso_run(&peers, &lens, &mut consumed, &mut out).unwrap();
        assert_eq!(cnt, 54);
        assert_eq!(seg, 1200);
        assert_eq!(total, 54 * 1200);
        assert!(total <= UDP_GSO_MAX_PAYLOAD_BYTES);

        // Small packets hit UDP_GSO_MAX_SEGMENTS = 64 cap
        let small_lens = [100usize; 70];
        let mut consumed2 = [false; 70];
        let (cnt2, seg2, total2) =
            plan_gso_run(&peers, &small_lens, &mut consumed2, &mut out).unwrap();
        assert_eq!(cnt2, UDP_GSO_MAX_SEGMENTS);
        assert_eq!(seg2, 100);
        assert_eq!(total2, 6400);
    }

    #[test]
    fn next_gro_segment_splits_exact_tail_and_non_gro() {
        let mut cur = 0usize;
        assert_eq!(next_gro_segment(250, Some(100), &mut cur), Some((0, 100)));
        assert_eq!(next_gro_segment(250, Some(100), &mut cur), Some((100, 200)));
        assert_eq!(next_gro_segment(250, Some(100), &mut cur), Some((200, 250)));
        assert_eq!(next_gro_segment(250, Some(100), &mut cur), None);

        let mut cur2 = 0usize;
        assert_eq!(next_gro_segment(120, None, &mut cur2), Some((0, 120)));
        assert_eq!(next_gro_segment(120, None, &mut cur2), None);

        let mut cur3 = 0usize;
        assert_eq!(next_gro_segment(120, Some(0), &mut cur3), Some((0, 120)));
        assert_eq!(next_gro_segment(120, Some(0), &mut cur3), None);
    }

    fn empty_fib() -> Arc<FibStore> {
        Arc::new(FibStore::new(FibSnapshot::new(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        )))
    }

    #[test]
    fn server_rejects_wildcard_listener_without_explicit_opt_in() {
        let fib = empty_fib();
        for addr in ["0.0.0.0:0", "[::]:0"] {
            match DataPlaneUdpServer::bind(
                addr.parse().unwrap(),
                NodeShortId([0; 3]),
                Arc::clone(&fib),
                2,
                4,
            ) {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
                Ok(_) => panic!("non-loopback listener allowed"),
            }
        }
    }

    #[test]
    fn default_bind_enforces_exclusive_port_and_delivers_all_64_flows() {
        let local_short = NodeShortId([1, 2, 3]);
        let peer_short = NodeShortId([4, 5, 6]);
        let sid = SessionId(42);
        let key_bytes = [0x42u8; 32];
        let mut sessions = std::collections::HashMap::new();
        sessions.insert(
            sid,
            SessionKeyEntry::new(
                sid,
                peer_short,
                CipherSuite::Aes256Gcm,
                &key_bytes,
                &key_bytes,
            )
            .unwrap(),
        );
        let fib1 = Arc::new(FibStore::new(FibSnapshot::new(
            sessions,
            std::collections::HashMap::new(),
        )));

        let srv1 =
            DataPlaneUdpServer::bind("127.0.0.1:0".parse().unwrap(), local_short, fib1, 4, 8)
                .unwrap();
        assert!(!srv1.reuseport_enabled());
        let addr = srv1.local_addr();

        for w in [1, 4] {
            let dup = DataPlaneUdpServer::bind(addr, NodeShortId([9, 9, 9]), empty_fib(), w, 4);
            match dup {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse),
                Ok(_) => panic!("second independent node bound occupied port {addr}"),
            }
        }

        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
        let payload = b"exclusive-flow!!";
        for i in 1u64..=64 {
            let hdr = FrameHeader {
                frame_type: FrameType::DataL3,
                flags: FLAG_ENCRYPTED | FLAG_HAS_HOP_HEADER,
                payload_len: payload.len() as u16,
                session_id: sid,
                counter: i,
                hop: Some(HopHeader {
                    ttl: 8,
                    dst: local_short,
                }),
            };
            let mut pkt = vec![0u8; HEADER_LEN + payload.len() + TAG_LEN];
            let hdr_arr: &mut [u8; HEADER_LEN] = (&mut pkt[..HEADER_LEN]).try_into().unwrap();
            hdr.encode(hdr_arr);
            pkt[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&i.to_be_bytes());
            let (h, rest) = pkt.split_at_mut(HEADER_LEN);
            let tag = aead
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&h[..]),
                    &mut rest[..payload.len()],
                )
                .unwrap();
            rest[payload.len()..payload.len() + TAG_LEN].copy_from_slice(tag.as_ref());
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.send_to(&pkt, addr).unwrap();
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline && srv1.stats().local_delivered < 64 {
            thread::sleep(Duration::from_millis(10));
        }
        let st = srv1.stats();
        assert_eq!(st.local_delivered, 64);
        assert_eq!(st.dropped, 0);

        srv1.shutdown();
        let srv2 = DataPlaneUdpServer::bind(addr, local_short, empty_fib(), 2, 4).unwrap();
        srv2.shutdown();
    }

    #[test]
    fn partial_reuseport_failure_falls_back_cleanly_for_entire_group() {
        let mut attempts = 0usize;
        let (socks, rp) = open_worker_sockets_with_fallback(
            "127.0.0.1:0".parse().unwrap(),
            4,
            true,
            |addr, reuse, idx| {
                attempts += 1;
                if reuse && idx == 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "simulated partial worker reuseport failure",
                    ));
                }
                bind_socket_with_buffers(addr, reuse)
            },
        )
        .unwrap();
        assert!(
            !rp,
            "partial failure must disable reuseport for entire group"
        );
        assert_eq!(socks.len(), 4);
        assert!(attempts >= 4);
        let addr0 = socks[0].local_addr().unwrap();
        for s in &socks {
            assert_eq!(s.local_addr().unwrap(), addr0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejected_duplicate_listener_does_not_change_nonce_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.state");
        let mut cfg = DataPlaneConfig::loopback(
            "127.0.0.1:0".parse().unwrap(),
            NodeShortId([1, 2, 3]),
        );
        cfg.nonce_state_file = Some(path.clone());
        let first = DataPlaneUdpServer::bind_with_config(cfg.clone(), empty_fib()).unwrap();
        let before = std::fs::read(&path).unwrap();
        cfg.bind_addr = first.local_addr();
        match DataPlaneUdpServer::bind_with_config(cfg, empty_fib()) {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::AddrInUse),
            Ok(_) => panic!("duplicate nonce-owning server unexpectedly started"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        first.shutdown();
        let next = RestartSafeNonceGuard::open(&path).unwrap();
        assert_eq!(next.epoch(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reuseport_bind_blocks_duplicate_instance_in_same_process() {
        let srv = DataPlaneUdpServer::bind_with_reuseport(
            "127.0.0.1:0".parse().unwrap(),
            NodeShortId([1, 2, 3]),
            empty_fib(),
            4,
            4,
        )
        .unwrap();
        assert_eq!(srv.worker_count(), 4);
        assert!(srv.reuseport_enabled());
        let addr = srv.local_addr();

        match DataPlaneUdpServer::bind_with_reuseport(
            addr,
            NodeShortId([4, 5, 6]),
            empty_fib(),
            2,
            4,
        ) {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse),
            Ok(_) => panic!("duplicate reuseport instance allowed on {addr}"),
        }

        srv.shutdown();
        let srv2 = DataPlaneUdpServer::bind_with_reuseport(
            addr,
            NodeShortId([1, 2, 3]),
            empty_fib(),
            2,
            4,
        )
        .unwrap();
        srv2.shutdown();
    }
}
