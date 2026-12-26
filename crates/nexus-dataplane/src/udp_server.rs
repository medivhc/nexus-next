//! 多核零拷贝风格 UDP 转发服务（R411–R412，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! - 每个 worker 线程预分配独立 [`SlabPool`] 与 [`DataPlaneWorker`]，稳态热路径零堆分配；
//! - 原生不可靠 UDP Datagram 转发（`F412-2`），彻底消除可靠流队头阻塞；
//! - 注意：`SO_REUSEPORT` / `recvmmsg` / `sendmmsg` / `UDP_SEGMENT` (GSO) / `io_uring`
//!   内核批量卸载属于平台扩展层，公网 `real-vps` 5 Gbps 门禁在目标环境单独验收（`NOT_RUN`）。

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
use crate::worker::{DataPlaneWorker, ForwardResult, SharedReplayState};

const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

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
    reuseport_enabled: bool,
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
        Self::bind_inner(bind_addr, local_short, fib_store, workers, slab_slots, false)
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
        let shared_replay = Arc::new(std::sync::Mutex::new(SharedReplayState::new(
            init_gen, &init_fib,
        )));
        let mut handles = Vec::with_capacity(worker_count);
        for (idx, sock) in worker_sockets.into_iter().enumerate() {
            let fib = Arc::clone(&fib_store);
            let tx_ctr = Arc::clone(&shared_tx_counter);
            let replay_tbl = Arc::clone(&shared_replay);
            let stop_flag = Arc::clone(&stop);
            let fwd = Arc::clone(&forwarded);
            let loc = Arc::clone(&local_delivered);
            let drp = Arc::clone(&dropped);
            let handle = thread::Builder::new()
                .name(format!("nexus-dp-udp-{idx}"))
                .spawn(move || {
                    let mut pool = SlabPool::new(slab_slots.max(4), 2048);
                    let mut worker =
                        DataPlaneWorker::with_shared_state(local_short, fib, tx_ctr, replay_tbl);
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
                                        if dst.ip().is_loopback()
                                            && sock.send_to(&buf[..frame_len], dst).is_ok()
                                        {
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
                })?;
            handles.push(handle);
        }

        Ok(Self {
            local_addr,
            reuseport_enabled,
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
        self.reuseport_enabled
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

        let srv1 = DataPlaneUdpServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            local_short,
            fib1,
            4,
            8,
        )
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
        assert!(!rp, "partial failure must disable reuseport for entire group");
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
