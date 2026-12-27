//! 多核零拷贝风格 UDP 转发服务（R411–R412，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! - 每个 worker 线程预分配独立 [`SlabPool`] 与 [`DataPlaneWorker`]，稳态热路径零堆分配；
//! - 原生不可靠 UDP Datagram 转发（`F412-2`），彻底消除可靠流队头阻塞；
//! - Linux 稳态收发路径已实现 `recvmmsg` / `sendmmsg` 批量系统调用（[`UDP_BATCH_SIZE`]）；
//!   `UDP_SEGMENT` (GSO) / `UDP_GRO` 目前仅做内核能力探测上报（[`UdpOffloadCaps`]），
//!   实际 GSO 发送卸载路径尚未实现——caps 中 `*_send_enabled` 恒为 `false`，`SO_REUSEPORT` 已支持但默认关闭，`io_uring` 未启用。
//! - 公网 `real-vps` 5 Gbps 吞吐门禁（R411-R412 验收）尚未运行（`NOT_RUN`）；
//!   本 crate 当前仅接受 loopback 监听与 loopback 转发，属实验性数据面。

use std::collections::HashSet;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nexus_mesh_core::types::NodeShortId;

use crate::fib::FibStore;
use crate::slab::SlabPool;
use crate::worker::{DataPlaneWorker, ForwardResult, ShardedReplayState};

const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Linux `recvmmsg` / `sendmmsg` 单次批量系统调用最大包数（稳态零堆分配）。
pub const UDP_BATCH_SIZE: usize = 32;

/// 数据面内核卸载能力快照（纯安全 Rust 探测，非 Linux 平台自动降级为 `false`）。
///
/// 语义拆分（R411-R412 诚实化）：`*_supported` 是 `getsockopt` 探测到的内核能力，
/// 仅代表内核开关存在；`*_enabled` 表示发送路径实际启用的卸载。GSO 批量发送
/// （`UDP_SEGMENT`）尚未实现，故 `udp_gso_send_enabled` 恒为 `false`，
/// 上层不得据 `udp_gso_supported` 假设发送已卸载。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpOffloadCaps {
    /// 是否启用了 Linux `recvmmsg` / `sendmmsg` 批量收发路径。
    pub batch_mmsg: bool,
    /// 内核套接字是否支持 `UDP_SEGMENT` (GSO)（仅探测结果，不代表发送路径已启用）。
    pub udp_gso_supported: bool,
    /// 内核套接字是否支持 `UDP_GRO`（仅探测结果）。
    pub udp_gro_supported: bool,
    /// GSO（`UDP_SEGMENT`）批量发送路径是否实际启用；当前未实现，恒为 `false`。
    pub udp_gso_send_enabled: bool,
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
#[derive(Debug, Clone, Copy, Default)]
pub struct UdpServerStats {
    pub forwarded: u64,
    pub local_delivered: u64,
    pub dropped: u64,
}

/// 多线程 UDP 转发服务器。
pub struct DataPlaneUdpServer {
    local_addr: SocketAddr,
    offload_caps: UdpOffloadCaps,
    worker_count: usize,
    stop: Arc<AtomicBool>,
    forwarded: Arc<AtomicU64>,
    local_delivered: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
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
#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    sock: UdpSocket,
    mut pool: SlabPool,
    mut worker: DataPlaneWorker,
    stop_flag: Arc<AtomicBool>,
    fwd: Arc<AtomicU64>,
    loc: Arc<AtomicU64>,
    drp: Arc<AtomicU64>,
) {
    use std::io::{IoSlice, IoSliceMut};
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{recvmmsg, sendmmsg, MsgFlags, MultiHeaders, SockaddrStorage};

    let fd = sock.as_raw_fd();
    let batch = UDP_BATCH_SIZE.min(pool.capacity()).max(1);
    let mut rx_headers = MultiHeaders::<SockaddrStorage>::preallocate(batch, None);
    let mut tx_headers = MultiHeaders::<SockaddrStorage>::preallocate(batch, None);
    let mut rx_lens = [0usize; UDP_BATCH_SIZE];
    let mut tx_slots = [0usize; UDP_BATCH_SIZE];
    let mut tx_lens = [0usize; UDP_BATCH_SIZE];
    let mut tx_addrs: [Option<SockaddrStorage>; UDP_BATCH_SIZE] = [None; UDP_BATCH_SIZE];

    while !stop_flag.load(Ordering::Relaxed) {
        let received = {
            let mut slot_iter = pool.chunks_mut(batch);
            let mut iovs: [[IoSliceMut<'_>; 1]; UDP_BATCH_SIZE] =
                std::array::from_fn(|_| [IoSliceMut::new(slot_iter.next().unwrap_or(&mut []))]);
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
                            n_rx += 1;
                        }
                    }
                    n_rx
                }
                Err(Errno::EAGAIN | Errno::EINTR) => continue,
                Err(_) => {
                    drp.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        };

        if received == 0 {
            continue;
        }

        let mut tx_count = 0usize;
        let mut local_count = 0u64;
        let mut drop_count = 0u64;
        for (slot_idx, &n) in rx_lens.iter().enumerate().take(received) {
            let buf = pool.slot_mut(slot_idx);
            match worker.process_in_place(buf, n) {
                ForwardResult::Forwarded {
                    next_session,
                    frame_len,
                } => {
                    if let Some(dst) = worker.peer_addr(&next_session) {
                        if dst.ip().is_loopback() {
                            tx_slots[tx_count] = slot_idx;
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

        if tx_count > 0 {
            let mut offset = 0usize;
            while offset < tx_count {
                let rem = tx_count - offset;
                let slices: [[IoSlice<'_>; 1]; UDP_BATCH_SIZE] = std::array::from_fn(|i| {
                    if i < rem {
                        let idx = offset + i;
                        [IoSlice::new(&pool.slot(tx_slots[idx])[..tx_lens[idx]])]
                    } else {
                        [IoSlice::new(&[])]
                    }
                });
                match sendmmsg(
                    fd,
                    &mut tx_headers,
                    &slices[..rem],
                    &tx_addrs[offset..tx_count],
                    [],
                    MsgFlags::empty(),
                ) {
                    Ok(results) => {
                        let sent = results.count();
                        if sent == 0 {
                            drop_count += (tx_count - offset) as u64;
                            break;
                        }
                        fwd.fetch_add(sent as u64, Ordering::Relaxed);
                        offset += sent;
                    }
                    Err(Errno::EINTR) => continue,
                    Err(_) => {
                        drop_count += (tx_count - offset) as u64;
                        break;
                    }
                }
            }
        }

        if local_count > 0 {
            loc.fetch_add(local_count, Ordering::Relaxed);
        }
        if drop_count > 0 {
            drp.fetch_add(drop_count, Ordering::Relaxed);
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn run_worker_loop(
    sock: UdpSocket,
    mut pool: SlabPool,
    mut worker: DataPlaneWorker,
    stop_flag: Arc<AtomicBool>,
    fwd: Arc<AtomicU64>,
    loc: Arc<AtomicU64>,
    drp: Arc<AtomicU64>,
) {
    let Some(slot) = pool.acquire() else {
        return;
    };
    let buf = pool.slot_mut(slot);
    while !stop_flag.load(Ordering::Relaxed) {
        match sock.recv_from(buf) {
            Ok((n, _peer)) => match worker.process_in_place(buf, n) {
                ForwardResult::Forwarded {
                    next_session,
                    frame_len,
                } => {
                    if let Some(dst) = worker.peer_addr(&next_session) {
                        if dst.ip().is_loopback() && sock.send_to(&buf[..frame_len], dst).is_ok() {
                            fwd.fetch_add(1, Ordering::Relaxed);
                        } else {
                            drp.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        drp.fetch_add(1, Ordering::Relaxed);
                    }
                }
                ForwardResult::LocalDeliver { .. } => {
                    loc.fetch_add(1, Ordering::Relaxed);
                }
                ForwardResult::Dropped(_) => {
                    drp.fetch_add(1, Ordering::Relaxed);
                }
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => {
                drp.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    pool.release(slot);
}

impl DataPlaneUdpServer {
    /// 启动单/多 worker UDP 转发服务（默认严格独占绑定端口，放大 4 MiB 缓冲并跨 worker 克隆同一套接字，零 `unsafe`）。
    ///
    /// 默认不启用 `SO_REUSEPORT`，防止同主机其他独立节点误绑相同端口并窃取/丢弃本节点数据报。
    pub fn bind(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
    ) -> io::Result<Self> {
        Self::bind_inner(
            bind_addr,
            local_short,
            fib_store,
            workers,
            slab_slots,
            false,
        )
    }

    /// 显式启用同实例多 worker `SO_REUSEPORT` 绑定（仅限已确保单主机单进程独占端口的部署场景）。
    ///
    /// 同进程内通过端口占领表阻止第二个实例重复绑定同一地址；若任一 worker 创建失败则整组回退到单独占套接字克隆。
    pub fn bind_with_reuseport(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
    ) -> io::Result<Self> {
        Self::bind_inner(bind_addr, local_short, fib_store, workers, slab_slots, true)
    }

    fn bind_inner(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
        allow_reuseport: bool,
    ) -> io::Result<Self> {
        // Even an explicit lab build must not expose a public listener.
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental dataplane listener requires loopback",
            ));
        }

        // 若调用方指定非零端口，提前在进程内占领，防止 reuseport 下同进程双实例竞争同一地址。
        let pre_reservation = if bind_addr.port() != 0 {
            Some(AddrReservation::reserve(bind_addr)?)
        } else {
            None
        };

        let worker_count = workers.max(1);
        let (worker_sockets, reuseport_enabled) = open_worker_sockets_with_fallback(
            bind_addr,
            worker_count,
            allow_reuseport,
            |addr, rp, _idx| bind_socket_with_buffers(addr, rp),
        )?;

        let local_addr = worker_sockets[0].local_addr()?;
        let (udp_gso_supported, udp_gro_supported) = probe_kernel_gso_gro(&worker_sockets[0]);
        let offload_caps = UdpOffloadCaps {
            batch_mmsg: cfg!(target_os = "linux"),
            udp_gso_supported,
            udp_gro_supported,
            // GSO 批量发送路径尚未实现：探测结果只如实上报 supported，enabled 恒 false。
            udp_gso_send_enabled: false,
            reuseport_enabled,
        };
        let reservation = match pre_reservation {
            Some(r) => Some(r),
            None => Some(AddrReservation::reserve(local_addr)?),
        };

        let stop = Arc::new(AtomicBool::new(false));
        let forwarded = Arc::new(AtomicU64::new(0));
        let local_delivered = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));

        let shared_tx_counter = Arc::new(AtomicU64::new(1));
        let (init_gen, init_fib) = fib_store.load();
        // 防重放状态按 session_id 分片（REPLAY_SHARD_COUNT 个分片锁）：
        // 热路径只锁命中的单个分片；tx counter 仍为全局 AtomicU64 CAS（无锁、
        // 跨 worker nonce 严格唯一且相邻语义不变），二者均无全局互斥串行点。
        let shared_replay = Arc::new(ShardedReplayState::new(init_gen, &init_fib));
        let mut handles = Vec::with_capacity(worker_count);
        for (idx, sock) in worker_sockets.into_iter().enumerate() {
            let fib = Arc::clone(&fib_store);
            let tx_ctr = Arc::clone(&shared_tx_counter);
            let replay_tbl = Arc::clone(&shared_replay);
            let stop_flag = Arc::clone(&stop);
            let fwd = Arc::clone(&forwarded);
            let loc = Arc::clone(&local_delivered);
            let drp = Arc::clone(&dropped);
            let min_slots = if cfg!(target_os = "linux") {
                slab_slots.max(UDP_BATCH_SIZE)
            } else {
                slab_slots.max(4)
            };
            let handle = thread::Builder::new()
                .name(format!("nexus-dp-udp-{idx}"))
                .spawn(move || {
                    let pool = SlabPool::new(min_slots, 2048);
                    let worker =
                        DataPlaneWorker::with_shared_state(local_short, fib, tx_ctr, replay_tbl);
                    run_worker_loop(sock, pool, worker, stop_flag, fwd, loc, drp);
                })?;
            handles.push(handle);
        }

        Ok(Self {
            local_addr,
            offload_caps,
            worker_count,
            stop,
            forwarded,
            local_delivered,
            dropped,
            handles,
            _reservation: reservation,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 返回是否已为每个 worker 成功启用 `SO_REUSEPORT` 独立内核接收队列。
    pub fn reuseport_enabled(&self) -> bool {
        self.offload_caps.reuseport_enabled
    }

    /// 返回当前数据面的内核卸载能力快照。
    ///
    /// 注意：`udp_gso_send_enabled` 恒为 `false`（发送卸载未实现），`udp_gso_supported`
    /// 仅为内核探测结果，上层决策应以 `*_enabled` 字段为准。
    pub fn offload_caps(&self) -> UdpOffloadCaps {
        self.offload_caps
    }

    pub fn worker_count(&self) -> usize {
        self.worker_count
    }

    pub fn stats(&self) -> UdpServerStats {
        UdpServerStats {
            forwarded: self.forwarded.load(Ordering::Relaxed),
            local_delivered: self.local_delivered.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        self._reservation.take();
    }
}

impl Drop for DataPlaneUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
        self._reservation.take();
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;
    use crate::fib::{FibSnapshot, SessionKeyEntry};
    use nexus_mesh_core::frame::{
        FrameHeader, FrameType, HopHeader, FLAG_ENCRYPTED, FLAG_HAS_HOP_HEADER, HEADER_LEN, TAG_LEN,
    };
    use nexus_mesh_core::types::{CipherSuite, SessionId};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

    #[test]
    fn gso_caps_split_probed_vs_enabled() {
        // Default：未探测/未启用时 enabled 必须为 false。
        let caps = UdpOffloadCaps::default();
        assert!(!caps.udp_gso_send_enabled);
        assert!(!caps.udp_gso_supported);
        assert!(!caps.udp_gro_supported);
    }

    #[test]
    fn bound_server_reports_gso_probe_but_never_claims_send_enabled() {
        // 即使内核探测到 GSO/GRO 支持（supported 可能为 true），发送路径未实现，
        // udp_gso_send_enabled 必须恒为 false，避免上层误判发送已卸载。
        let fib = empty_fib();
        let server =
            DataPlaneUdpServer::bind("127.0.0.1:0".parse().unwrap(), NodeShortId([9; 3]), fib, 1, 64)
                .unwrap();
        let caps = server.offload_caps();
        assert!(!caps.udp_gso_send_enabled);
        server.shutdown();
    }

    fn empty_fib() -> Arc<FibStore> {
        Arc::new(FibStore::new(FibSnapshot::new(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        )))
    }

    #[test]
    fn lab_server_rejects_wildcard_listener() {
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

        // 第二个独立节点绝不能绑定同一端口（无论是 1 worker 还是 4 worker）。
        for w in [1, 4] {
            let dup = DataPlaneUdpServer::bind(addr, NodeShortId([9, 9, 9]), empty_fib(), w, 4);
            match dup {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::AddrInUse),
                Ok(_) => panic!("second independent node bound occupied port {addr}"),
            }
        }

        // 从 64 个不同本地源端口各发送 1 个有效加密包，全部 64 个必须交付到 srv1。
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

        // 关闭首节点后，端口可重新独占绑定。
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

        // 同进程第二个实例即使显式请求 reuseport 也必须被端口占领表拦截。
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
        // 关闭后释放占领，可重新启动。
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
