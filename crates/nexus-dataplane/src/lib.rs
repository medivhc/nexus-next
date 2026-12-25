//! Nexus Mesh v2 服务端多核零堆分配高性能数据面（Phase 3 M3.1，R411–R412）。
//!
//! 关键设计：
//! - [`slab::SlabPool`]：启动期一次性预分配定长包缓冲池，稳态热路径零堆分配；
//! - [`fib::FibStore`]：控制面原子发布不可变 `Arc<FibSnapshot>`，数据面 worker 按代际无锁缓存；
//! - [`worker::DataPlaneWorker`]：`Send + Sync` per-core 原地 AEAD 解密/验签、防重放、TTL 递减与重封转发。

#![forbid(unsafe_code)]

pub mod fib;
pub mod slab;
pub mod udp_server;
pub mod worker;
