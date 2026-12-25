#![forbid(unsafe_code)]
//! Nexus Mesh v2 多线程 `Send + Sync` 原生多传输引擎（`R401`–`R405`）。
//!
//! - 同一 `SessionId` 挂载 Raw UDP / QUIC (RFC 9221 Datagram) / TCP+TLS 1.3 / WSS(443) / Relay443；
//! - 底层外层传输与端到端 `Noise_IKpsk2` 会话完全解耦，支持 `< 300 ms` 切网与故障无感迁移；
//! - 随包提供单二进制无状态 443 端口复用中继 `nexus-relay`。

pub mod control;
pub mod engine;
pub mod fec_wire;
pub mod l3;
pub mod node;
pub mod quic;
pub mod relay;
pub mod stun;
pub mod tcp_tls;
pub mod tls;
pub mod tun_device;
pub mod udp;
pub mod wss;
