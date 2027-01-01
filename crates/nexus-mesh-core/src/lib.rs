#![forbid(unsafe_code)]
//! Nexus Mesh v2 纯逻辑内核（`R401`–`R405`、`R415`）。
//!
//! 本 crate 严格处于纯逻辑层（受 `tools/check.py` `PURE` 规则门禁）：
//! - 不允许 `unsafe`、网络/文件 I/O、异步运行时、系统时钟与隐式随机数源；
//! - 所有时间戳（毫秒）与随机熵字节均由调用方显式注入，确保 100% 确定性仿真可复现。

pub mod compress;
pub mod discovery;
pub mod fec;
pub mod frame;
pub mod ipam;
pub mod mobility;
pub mod nat;
pub mod noise;
pub mod ospf;
pub mod replay;
pub mod types;
