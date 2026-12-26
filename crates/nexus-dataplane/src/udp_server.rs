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
use crate::worker::{DataPlaneWorker, ForwardResult};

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
    stop: Arc<AtomicBool>,
    forwarded: Arc<AtomicU64>,
    local_delivered: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    handles: Vec<JoinHandle<()>>,
}

impl DataPlaneUdpServer {
    /// 启动单/多 worker UDP 转发服务（使用 `try_clone` 共享已绑定端口，零 `unsafe`）。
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
        let base_sock = UdpSocket::bind(bind_addr)?;
        base_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        let local_addr = base_sock.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let forwarded = Arc::new(AtomicU64::new(0));
        let local_delivered = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));

        let worker_count = workers.max(1);
        let shared_tx_counter = Arc::new(AtomicU64::new(1));
        let (_, init_fib) = fib_store.load();
        let mut init_replays = std::collections::HashMap::with_capacity(init_fib.session_count());
        for &sid in init_fib.session_ids() {
            init_replays.insert(sid, nexus_mesh_core::replay::ReplayWindow::new());
        }
        let shared_replay = Arc::new(std::sync::Mutex::new(init_replays));
        let mut handles = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let sock = base_sock.try_clone()?;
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
            match DataPlaneUdpServer::bind(addr.parse().unwrap(), NodeShortId([0; 3]), Arc::clone(&fib), 2, 4) {
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
                Ok(_) => panic!("non-loopback listener allowed"),
            }
        }
    }
}
