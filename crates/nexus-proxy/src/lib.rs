//! Nexus Mesh v2 单进程原生代理运行时（Phase 2 M2.2，R406–R408）。
//!
//! 彻底淘汰外部 `clash-rs` 子进程，统一承载：
//! - 混合入站（SOCKS5 / HTTP CONNECT）+ TLS/HTTP/QUIC SNI 嗅探；
//! - 原生出站协议栈（Direct / SOCKS5 / HTTP CONNECT / Trojan TLS 1.3 / Shadowsocks AEAD / VLESS）；
//! - 后台非阻塞健康探测与策略组选路；
//! - Layer 0 `.internal` / 全局 `Reject` / R107 / 未知 UID fail-closed 安全管线。

#![forbid(unsafe_code)]

pub mod dns_server;
pub mod health;
pub mod listener;
pub mod outbound;
pub mod policy_groups;
