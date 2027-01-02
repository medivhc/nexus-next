//! Nexus Mesh v2 服务端多核零堆分配高性能数据面（R411 / R412，纯安全 Rust `#![forbid(unsafe_code)]`）。
//!
//! 核心能力与生产安全保证：
//! - 无锁代际快照 FIB（[`FibStore`]）与预分配定长 [`SlabPool`]（热路径 0 heap allocs/pkt）；
//! - 每会话 64B 对齐 `AtomicU64` TX 计数器（消除跨会话全局 CAS 争用，#388）+ 崩溃/重启持久化 Nonce 水位守卫（[`RestartSafeNonceGuard`]）；
//! - 跨 worker 强制 16 分片防重放窗口（[`ShardedReplayState`]）；
//! - Linux 纯安全 Rust 内核卸载：`SO_REUSEPORT`、`recvmmsg`/`sendmmsg`、`UDP_SEGMENT` (GSO)、`UDP_GRO` 及 TUN `IFF_VNET_HDR`（[`TunOffloadDevice`]，#387）；
//! - 生产级可复用服务句柄 [`DataPlaneServerHandle`]（默认仅回环监听，需显式 `allow_non_loopback` 启用非回环）。

#![forbid(unsafe_code)]

pub mod fib;
pub mod nonce_guard;
pub mod slab;
pub mod tun_offload;
pub mod udp_server;
pub mod worker;

pub use fib::{FibSnapshot, FibStore, SessionKeyEntry};
pub use nonce_guard::{RestartSafeNonceGuard, DEFAULT_NONCE_STRIDE};
pub use slab::{SlabPool, DEFAULT_SLOT_BYTES};
pub use tun_offload::{TunOffloadCaps, TunOffloadConfig, TunOffloadDevice, TUN_VIRTIO_HDR_LEN};
pub use udp_server::{
    DataPlaneConfig, DataPlaneEgress, DataPlaneServerHandle, DataPlaneUdpServer,
    ExternalDatagramAction, ExternalDatagramHandler, UdpOffloadCaps, UdpServerStats,
    EXTERNAL_INLINE_REPLY_MAX, UDP_BATCH_SIZE, UDP_GSO_MAX_PAYLOAD_BYTES, UDP_GSO_MAX_SEGMENTS,
};
pub use worker::{
    DataPlaneWorker, DropReason, ForwardResult, ShardedReplayState, SharedReplayTable,
    REPLAY_SHARD_COUNT,
};
