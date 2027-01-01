#![forbid(unsafe_code)]
//! Nexus Mesh v2 单进程原生代理纯逻辑核（`R406`–`R408`）。
//!
//! 严格满足 `tools/check.py` `PURE` 约束：零 `unsafe`、零 I/O、零系统时钟、零隐式 RNG。

pub mod dns;
pub mod path_planner;
pub mod pipeline;
pub mod policy_sync;
pub mod rules;
pub mod sniff;
pub mod subscription;
