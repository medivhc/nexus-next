//! 多核零拷贝风格 UDP 转发服务（R411–R412，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! - 每个 worker 线程预分配独立 [`SlabPool`] 与 [`DataPlaneWorker`]，稳态热路径零堆分配；
//! - 原生不可靠 UDP Datagram 转发（`F412-2`），彻底消除可靠流队头阻塞；
//! - 注意：`SO_REUSEPORT` / `recvmmsg` / `sendmmsg` / `UDP_SEGMENT` (GSO) / `io_uring`
//!   内核批量卸载属于平台扩展层，公网 `real-vps` 5 Gbps 门禁在目标环境单独验收（`NOT_RUN`）。

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nexus_mesh_core::types::NodeShortId;

use crate::fib::FibStore;
use crate::slab::SlabPool;
use crate::worker::{DataPlaneWorker, ForwardResult, SharedReplayState};

const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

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
}

#[cfg(unix)]
fn bind_worker_socket(addr: SocketAddr) -> io::Result<(UdpSocket, bool)> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let reuseport_ok = sock.set_reuse_port(true).is_ok();
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.bind(&addr.into())?;
    let std_sock: UdpSocket = sock.into();
    std_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    Ok((std_sock, reuseport_ok))
}

impl DataPlaneUdpServer {
    /// 启动单/多 worker UDP 转发服务。
    ///
    /// - Unix/Linux：优先为每个 worker 创建独立 `SO_REUSEPORT` 套接字（消除多核共享单 socket 锁争用），
    ///   并尝试放大收发缓冲至 4 MiB（零 `unsafe`）。
    /// - 其他平台或 `SO_REUSEPORT` 不可用时：退化为 `try_clone` 共享端口。
    pub fn bind(
        bind_addr: SocketAddr,
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        workers: usize,
        slab_slots: usize,
    ) -> io::Result<Self> {
        // Even an explicit lab build must not expose a public listener.
        if !bind_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "experimental dataplane listener requires loopback",
            ));
        }

        let worker_count = workers.max(1);
        #[cfg(unix)]
        let (worker_sockets, reuseport_enabled) = {
            let (first_sock, rp0) = bind_worker_socket(bind_addr)?;
            let actual_addr = first_sock.local_addr()?;
            let mut socks = Vec::with_capacity(worker_count);
            socks.push(first_sock);
            let mut all_rp = rp0;
            for _ in 1..worker_count {
                if all_rp {
                    match bind_worker_socket(actual_addr) {
                        Ok((s, ok)) => {
                            all_rp = all_rp && ok;
                            socks.push(s);
                        }
                        Err(_) => {
                            all_rp = false;
                            socks.push(socks[0].try_clone()?);
                        }
                    }
                } else {
                    socks.push(socks[0].try_clone()?);
                }
            }
            (socks, all_rp)
        };
        #[cfg(not(unix))]
        let (worker_sockets, reuseport_enabled) = {
            let base_sock = UdpSocket::bind(bind_addr)?;
            base_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
            let mut socks = Vec::with_capacity(worker_count);
            socks.push(base_sock);
            for _ in 1..worker_count {
                socks.push(socks[0].try_clone()?);
            }
            (socks, false)
        };

        let local_addr = worker_sockets[0].local_addr()?;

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
    }
}

impl Drop for DataPlaneUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::*;
    use crate::fib::FibSnapshot;

    #[test]
    fn lab_server_rejects_wildcard_listener() {
        let fib = Arc::new(FibStore::new(FibSnapshot::new(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        )));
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

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_multi_worker_enables_so_reuseport() {
        let fib = Arc::new(FibStore::new(FibSnapshot::new(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        )));
        let srv = DataPlaneUdpServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            NodeShortId([1, 2, 3]),
            fib,
            4,
            4,
        )
        .unwrap();
        assert_eq!(srv.worker_count(), 4);
        assert!(srv.reuseport_enabled());
        srv.shutdown();
    }
}
