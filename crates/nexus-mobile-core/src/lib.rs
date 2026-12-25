#![forbid(unsafe_code)]
//! Nexus Mesh v2 跨平台移动端轻量内核（`R409`–`R410`）。
//!
//! 同时面向 Android `VpnService` 与后续 iOS `NEPacketTunnelProvider`（50 MiB 内存硬上限，
//! 目标稳态 RSS `< 25 MiB`），严格遵循 `tools/check.py` `PURE` 约束。

pub mod budget;
pub mod power;
pub mod push_hub;
pub mod uid_cache;
